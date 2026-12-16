#!/usr/bin/env python3
"""check_html.py - verify the lab-guide/ HTML pages against README.md.

    python3 tools/check_html.py README.md lab-guide

Checks every page: well-formed (every tag closed), no <style>/<script>/<details>/<summary>,
every element carries an inline style, every href="#x" resolves to an id ON THE SAME PAGE,
size below MAX_PAGE_BYTES. Over all pages together: element counts match the Markdown,
no relative links, no leftover Markdown syntax outside code, images at 50% width.
Exit code = problems found.
"""
import glob
import os
import re
import sys
from html.parser import HTMLParser

# Largest page the lab platform has accepted so far: 33,616 bytes (Module 5 part 1, Dec 2026).
MAX_PAGE_BYTES = int(os.environ.get("MAX_PAGE_BYTES", "34000"))

VOID = {"br", "hr", "img", "meta", "input"}


class P(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.errors, self.counts, self.ids, self.hrefs = [], [], {}, set(), []
        self.unstyled, self.imgs, self.text_outside_code, self.in_code = set(), [], [], 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.counts[tag] = self.counts.get(tag, 0) + 1
        if tag in ("code", "pre"):
            self.in_code += 1
        if "id" in a:
            self.ids.add(a["id"])
        if "href" in a:
            self.hrefs.append(a["href"])
        if tag == "img":
            self.imgs.append(a.get("src", ""))
        if "style" not in a and tag not in ("thead", "tbody", "tr", "em", "strong", "br"):
            self.unstyled.add(tag)
        if tag not in VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in ("code", "pre"):
            self.in_code -= 1
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unexpected </{tag}> (open: {self.stack[-3:]})")
            if tag in self.stack:
                while self.stack and self.stack.pop() != tag:
                    pass
            return
        self.stack.pop()

    def handle_data(self, data):
        if not self.in_code:
            self.text_outside_code.append(data)


md_path, page_dir = sys.argv[1], sys.argv[2]
md = open(md_path, encoding="utf-8").read()
files = sorted(glob.glob(os.path.join(page_dir, "*.html")))
problems = 0


def check(ok, msg):
    global problems
    print(("  [OK]   " if ok else "  [FAIL] ") + msg)
    if not ok:
        problems += 1


# ---- page plan (from md2html.py): page 1 is hand-written and only checked for format
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import md2html  # noqa: E402
generated = [os.path.join(page_dir, p[0]) for p in md2html.PAGES]
first = os.path.join(page_dir, md2html.FIRST_PAGE[0])
print(f"{len(files)} page(s) in {page_dir}/ (plan: 1 hand-written + {len(generated)} generated = {md2html.TOTAL})")
check(sorted(files) == sorted(generated + ([first] if os.path.exists(first) else [])),
      f"page files match the plan (extra: {sorted(set(files) - set(generated) - {first}) or 'none'}, "
      f"missing: {sorted(set(generated) - set(files)) or 'none'})")
check(os.path.exists(first), f"hand-written page 1 present ({md2html.FIRST_PAGE[0]})")
for f in generated:
    page = open(f, encoding="utf-8").read()
    want_bar = f"Page {generated.index(f) + md2html.OFFSET} of {md2html.TOTAL}"
    check(want_bar in page, f"{os.path.basename(f)} header says '{want_bar}'")
    xrefs = [int(n) for n in re.findall(r"</span> \(page (\d+)\)", page)]
    check(all(md2html.OFFSET <= n <= md2html.TOTAL for n in xrefs),
          f"{os.path.basename(f)} cross-page references within pages {md2html.OFFSET}-{md2html.TOTAL}")
for f in sorted(set(files) | {first} if os.path.exists(first) else set(files)):
    page = open(f, encoding="utf-8").read()
    pp = P()
    pp.feed(page)
    size = len(page.encode())
    bad = sorted({x[1:] for x in pp.hrefs if x.startswith("#") and x[1:] not in pp.ids})
    # The lab-platform editor runs the HTML through Markdown first: a blank line ends an HTML
    # block, and a following line indented by 4+ spaces turns into a Markdown code block.
    blank = len(re.findall(r"\n[ \t]*\n", page))
    indented = sum(1 for ln in page.split("\n") if re.match(r"^( {4}|\t)", ln))
    ok = not pp.errors and not pp.stack and not bad and size <= MAX_PAGE_BYTES and not blank and not indented
    check(ok, f"{os.path.basename(f):34} {size:>6} bytes, well-formed, same-page links resolve, "
              f"no blank / indented lines"
              + (f" | errors={pp.errors[:2]} unclosed={pp.stack} missing={bad} blank={blank} "
                 f"indented={indented}" if not ok else ""))

# ---- all generated pages together (= README.md content)
h = "".join(open(f, encoding="utf-8").read() for f in generated)
p = P()
for f in generated:
    p.feed(open(f, encoding="utf-8").read())
p.counts["codeblock"] = len(re.findall(r'<div style="font-family:[^"]*white-space:nowrap;">', h))
check(not re.search(r"<pre[ >]", h), "no <pre> tags (code blocks are styled <div> + <br>)")
imgs_styles = re.findall(r'<img [^>]*style="([^"]*)"', h)
check(imgs_styles and all("width:50%" in s for s in imgs_styles),
      f"all {len(imgs_styles)} images displayed at width:50%")


# Markdown counts (outside fenced code)
md_nocode = re.sub(r"^\s*>?\s*```.*?^\s*>?\s*```", "", md, flags=re.S | re.M)
want = {
    "h1": len(re.findall(r"^# ", md_nocode, re.M)),
    "h2": len(re.findall(r"^## ", md_nocode, re.M)),
    "h3": len(re.findall(r"^### ", md_nocode, re.M)),
    "h4": len(re.findall(r"^#### ", md_nocode, re.M)),
    "codeblock": len(re.findall(r"^\s*>?\s*```\w*\s*$", md, re.M)) // 2,
    "table": len(re.findall(r"^\s*\|\s*:?-", md_nocode, re.M)),
    "img": len(re.findall(r"<img ", md_nocode)),
    "hr": len(re.findall(r"^---$", md_nocode, re.M)),
}
alerts_md = len(re.findall(r"^> \[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]", md, re.M))
tasks_md = len(re.findall(r"^\s*- \[[ xX]\] ", md, re.M))

check(not p.errors and not p.stack, f"well-formed HTML ({len(p.errors)} errors, unclosed: {p.stack})")
for e in p.errors[:5]:
    print("         " + e)
for tag in ("style", "script", "details", "summary", "html", "head", "body"):
    check(tag not in p.counts, f"no <{tag}> tags")
check(not p.unstyled, f"every element has an inline style (unstyled: {sorted(p.unstyled) or 'none'})")
for tag, n in want.items():
    check(p.counts.get(tag, 0) == n, f"<{tag}> count {p.counts.get(tag, 0)} == Markdown {n}")
check(h.count("\u2139\ufe0f Note") + h.count("Tip</div>") + h.count("Important</div>") +
      h.count("Caution</div>") + h.count("Warning</div>") == alerts_md, f"{alerts_md} alert boxes")
check(h.count("\u2610&nbsp;") + h.count("\u2611&nbsp;") == tasks_md
      or len(re.findall(r"[\u2610\u2611]\xa0", h)) == tasks_md, f"{tasks_md} checklist items")
rel = [x for x in p.hrefs + p.imgs if not re.match(r"^(https?:|mailto:|#)", x)]
check(not rel, f"no relative links/images left ({rel[:3] or 'none'})")
text = "".join(p.text_outside_code)
left = [pat for pat in (r"\*\*\S", r"\[!(NOTE|TIP|IMPORTANT|CAUTION)\]", r"\|\s*:?-{2,}", r"^#{1,4} ", r"\]\(")
        if re.search(pat, text, re.M)]
check(not left, f"no leftover Markdown syntax outside code ({left or 'none'})")
print(f"\nimages: {sorted(set(p.imgs))}")
sys.exit(problems)
