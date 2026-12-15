"""Render a Markdown document to a self-contained, printable HTML page.

    docker run --rm -v "$PWD:/w" -w /w python:3.12-slim \
        python docs/testing/md_to_html.py docs/testing/TESTING-SOP.md docs/testing/TESTING-SOP.html

Deliberately dependency-free. A document that describes how to verify the artefact
should not need a package index to be readable, and the subset of Markdown used here
-- headings, tables, fenced code, lists, bold, inline code -- is small enough that
handling it directly is shorter than justifying a dependency.

The stylesheet is inlined and sized for A4 so the page prints the same way it
displays. Chrome's --headless --print-to-pdf consumes the result.
"""

import html
import re
import sys

CSS = """
@page { size: A4; margin: 18mm 16mm; }
body { font-family: Georgia,'Times New Roman',serif; font-size: 10.5pt; line-height: 1.5;
       color: #1a1a1a; max-width: 190mm; margin: 0 auto; }
h1 { font-size: 20pt; border-bottom: 2px solid #1F3B4D; padding-bottom: 6px; margin-top: 0; }
h2 { font-size: 14pt; color: #1F3B4D; margin-top: 22px; border-bottom: 1px solid #ccd;
     padding-bottom: 3px; page-break-after: avoid; }
h3 { font-size: 11.5pt; color: #24506b; margin-top: 16px; page-break-after: avoid; }
table { border-collapse: collapse; width: 100%; margin: 10px 0; font-size: 9pt;
        page-break-inside: avoid; }
th { background: #1F3B4D; color: #fff; text-align: left; padding: 5px 7px; }
td { border-bottom: 1px solid #dde; padding: 4px 7px; vertical-align: top; }
tr:nth-child(even) td { background: #f7f9fb; }
code { font-family: Consolas,'Courier New',monospace; font-size: 9pt;
       background: #eef1f4; padding: 1px 4px; border-radius: 3px; }
pre { background: #f4f6f8; border-left: 3px solid #1F3B4D; padding: 9px 12px;
      overflow-x: auto; page-break-inside: avoid; }
pre code { background: none; padding: 0; font-size: 8.5pt; line-height: 1.4; }
blockquote { border-left: 3px solid #bbc; margin-left: 0; padding-left: 12px; color: #444; }
hr { border: none; border-top: 1px solid #ccd; margin: 20px 0; }
li { margin: 3px 0; }
strong { color: #10222e; }
"""


def inline(text):
    """Bold, inline code and arrows. Escaping happens first so a stray < in the
    prose cannot open a tag, then the markers are converted back into real tags."""
    text = html.escape(text)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<em>\1</em>", text)
    return text.replace("--&gt;", "&rarr;").replace("-&gt;", "&rarr;")


def convert(source):
    out, lines, i = [], source.split("\n"), 0

    while i < len(lines):
        line = lines[i]

        if line.startswith("```"):
            i += 1
            block = []
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(html.escape(lines[i]))
                i += 1
            out.append("<pre><code>" + "\n".join(block) + "</code></pre>")
            i += 1
            continue

        # A table is a header row, a separator of dashes, then body rows.
        if line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|$", lines[i + 1]):
            head = [c.strip() for c in line.strip("|").split("|")]
            out.append("<table><tr>" + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr>")
            i += 2
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip("|").split("|")]
                out.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in cells) + "</tr>")
                i += 1
            out.append("</table>")
            continue

        if re.match(r"^(-{3,}|\*{3,})$", line.strip()):
            out.append("<hr>")
            i += 1
            continue

        heading = re.match(r"^(#{1,4})\s+(.*)$", line)
        if heading:
            level = len(heading.group(1))
            out.append(f"<h{level}>{inline(heading.group(2))}</h{level}>")
            i += 1
            continue

        if re.match(r"^\s*[-*]\s+", line):
            items = []
            while i < len(lines) and re.match(r"^\s*[-*]\s+", lines[i]):
                items.append("<li>" + inline(re.sub(r"^\s*[-*]\s+", "", lines[i])) + "</li>")
                i += 1
            out.append("<ul>" + "".join(items) + "</ul>")
            continue

        if re.match(r"^\s*\d+\.\s+", line):
            items = []
            while i < len(lines) and re.match(r"^\s*\d+\.\s+", lines[i]):
                items.append("<li>" + inline(re.sub(r"^\s*\d+\.\s+", "", lines[i])) + "</li>")
                i += 1
            out.append("<ol>" + "".join(items) + "</ol>")
            continue

        if line.startswith(">"):
            out.append("<blockquote>" + inline(line.lstrip("> ")) + "</blockquote>")
            i += 1
            continue

        if line.strip():
            para = [line]
            i += 1
            while i < len(lines) and lines[i].strip() and not re.match(
                    r"^(#{1,4}\s|\||```|>|\s*[-*]\s|\s*\d+\.\s|-{3,}$)", lines[i]):
                para.append(lines[i])
                i += 1
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            continue

        i += 1

    return "\n".join(out)


def main(md_path, html_path):
    with open(md_path, encoding="utf-8") as handle:
        source = handle.read()

    title = next((l.lstrip("# ").strip() for l in source.split("\n") if l.startswith("# ")), "Document")

    page = (f"<!doctype html><html><head><meta charset='utf-8'>"
            f"<title>{html.escape(title)}</title><style>{CSS}</style></head>"
            f"<body>{convert(source)}</body></html>")

    with open(html_path, "w", encoding="utf-8") as handle:
        handle.write(page)

    print(f"  wrote {html_path} ({len(page):,} bytes)")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
