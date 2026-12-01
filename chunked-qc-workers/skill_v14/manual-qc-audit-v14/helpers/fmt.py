#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fmt.py  --  shared terminal renderer for the finder summaries.

Every `<dim>_finder.py` builds its summary as a list of lines and prints it. Raw, those
lines run 200+ characters, bury the verdict tag in the middle, and print `path:None` for a
finding with no line number. This module takes that same text and lays it out for a
terminal: one aligned tag column, text wrapped with a hanging indent, section spacing, and
colour only when it is safe to use it.

It is PRESENTATION ONLY. It never changes a verdict, drops a finding, or touches `--json`
output -- the JSON packet the readers consume is produced by `find()`, not by this file.

Usage (in a finder's main):
    print(fmt.render(_summary(r)))

Environment:
    NO_COLOR=1        no ANSI escapes (also honoured automatically when stdout is a pipe)
    QC_FMT=plain      no colour, no wrapping, no capping -- the pre-v1.7 raw text
    QC_WIDTH=<n>      force a wrap width instead of the detected terminal size
    QC_MAX_ITEMS=<n>  how many same-tag items to print per run before summarising the rest
                      (default 12; 0 = no cap). FAIL/FAIL? items are NEVER capped.
"""
import os, re, sys, shutil, textwrap

# Tags a finder can emit at the start of an item line, in severity order. The value is the
# colour used when colour is on.
_TAGS = [
    ("FAIL?",  "red"),
    ("FAIL",   "red"),
    ("REVIEW", "yellow"),
    ("review", "yellow"),
    ("LIVE",   "cyan"),
    ("MANUAL", "cyan"),
    ("DEFER",  "cyan"),
    ("->VU5",  "magenta"),
    ("->VU2",  "magenta"),
    ("NOTE",   "dim"),
    ("note",   "dim"),
    ("surface", "blue"),
    ("signal", "blue"),
    ("ok",     "green"),
    ("SOLVE",  "blue"),
    ("LINKED", "blue"),
    ("UNLINK", "yellow"),
    ("HARNSS", "blue"),
    ("PROXY",  "blue"),
]
_TAG_W = 7                      # width of the tag column
# Tags whose items are never hidden behind a "+N more" line: a missed fail costs more than
# a long screen, so only the advisory tags are capped.
_NEVER_CAP = {"FAIL?", "FAIL"}
_ANSI = {"red": "\033[31m", "yellow": "\033[33m", "green": "\033[32m", "cyan": "\033[36m",
         "blue": "\033[34m", "magenta": "\033[35m", "dim": "\033[2m", "bold": "\033[1m",
         "reset": "\033[0m"}


def _plain():
    return os.environ.get("QC_FMT", "").lower() == "plain"


def _use_colour(stream):
    if _plain() or os.environ.get("NO_COLOR"):
        return False
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def _width():
    forced = os.environ.get("QC_WIDTH")
    if forced and forced.isdigit():
        return max(40, int(forced))
    try:
        cols = shutil.get_terminal_size(fallback=(100, 24)).columns
    except Exception:
        cols = 100
    return max(60, min(cols, 110))


def _max_items():
    raw = os.environ.get("QC_MAX_ITEMS")
    if raw and raw.strip().lstrip("-").isdigit():
        return max(0, int(raw))
    return 12


def _paint(text, colour, on):
    if not on or colour not in _ANSI:
        return text
    return _ANSI[colour] + text + _ANSI["reset"]


def _split_tag(stripped):
    """-> (tag, colour, rest) when the line opens with a known tag, else (None, None, line)."""
    for tag, colour in _TAGS:
        if stripped == tag:
            return tag, colour, ""
        if stripped.startswith(tag) and stripped[len(tag):len(tag) + 1] in (" ", "\t", ":"):
            return tag, colour, stripped[len(tag):].lstrip(": \t")
    return None, None, stripped


def _clean(text):
    """Cosmetic repairs that never change meaning."""
    # `path:None` (a finding with no line number) -> `path`
    text = re.sub(r'(?<=[\w/.\]-]):None\b', '', text)
    # collapse the runs of spaces finders use to fake columns
    text = re.sub(r'[ \t]{2,}', '  ', text)
    return text.rstrip()


def render(summary, stream=None):
    """Lay out a finder summary (a string or a list of lines) for the terminal."""
    stream = stream or sys.stdout
    lines = summary.splitlines() if isinstance(summary, str) else list(summary)
    if _plain():
        return "\n".join(_clean(ln) for ln in lines)

    colour = _use_colour(stream)
    width = _width()
    cap = _max_items()
    out, prev_was_item = [], False
    run_tag, run_n, run_hidden = None, 0, 0

    def _flush_run():
        nonlocal run_tag, run_n, run_hidden
        if run_hidden:
            out.append(" " * (4 + _TAG_W + 1)
                       + _paint("… +%d more %s item(s) — re-run with --json for the full list"
                                % (run_hidden, run_tag), "dim", colour))
        run_tag, run_n, run_hidden = None, 0, 0

    for raw in lines:
        line = _clean(raw.replace("\t", "  "))
        if not line.strip():
            _flush_run()
            out.append("")
            prev_was_item = False
            continue

        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        tag, tag_colour, rest = _split_tag(stripped)

        if tag is None:
            _flush_run()
            # A header (column 0) or a section line (indented, usually "[Label] …").
            if indent == 0:
                if out:
                    out.append("")
                out.append(_paint(stripped, "bold", colour))
            else:
                if prev_was_item:
                    out.append("")
                body = textwrap.wrap(stripped, width=width - 2,
                                     subsequent_indent="    ", break_long_words=False,
                                     break_on_hyphens=False) or [stripped]
                out.extend("  " + b for b in body)
            prev_was_item = False
            continue

        # An item line: "<pad><TAG> <text>" with the text wrapped under itself.
        if tag != run_tag:
            _flush_run()
            run_tag, run_n, run_hidden = tag, 0, 0
        run_n += 1
        if cap and tag not in _NEVER_CAP and run_n > cap:
            run_hidden += 1
            prev_was_item = True
            continue
        head = "    " + _paint(tag.ljust(_TAG_W), tag_colour, colour) + " "
        hang = " " * (4 + _TAG_W + 1)
        body = textwrap.wrap(rest, width=max(20, width - len(hang)),
                             break_long_words=False, break_on_hyphens=False) or [""]
        out.append(head + body[0])
        out.extend(hang + b for b in body[1:])
        prev_was_item = True

    _flush_run()
    return "\n".join(out).strip("\n")


# --------------------------------------------------------------------------- #
# Public helpers for callers that print incrementally (qc_selfcheck.py)        #
# --------------------------------------------------------------------------- #
def width():
    """The wrap width this module would use (honours QC_WIDTH / the terminal size)."""
    return _width()


def plain():
    """True when QC_FMT=plain asked for the raw, unwrapped text."""
    return _plain()


def colour_on(stream=None):
    return _use_colour(stream or sys.stdout)


def wrap(text, indent=0, first_prefix="", width_=None):
    """Wrap `text` to a list of lines, every line after the first indented by `indent`."""
    w = width_ or _width()
    body = textwrap.wrap(_clean(text), width=max(20, w - indent),
                         break_long_words=False, break_on_hyphens=False) or [""]
    pad = " " * indent
    return [first_prefix + body[0]] + [pad + b for b in body[1:]]


def row(tag, rid, title, evidence="", rid_w=11, tag_w=7, stream=None, truncate=False):
    """One '  [TAG]  RID  Title — evidence' row, kept on one line when it fits and wrapped
    under a hanging indent when it does not. `tag` may already carry ANSI escapes.

    truncate=True clips the evidence to a single line (used for PASS rows, whose evidence is
    corroboration rather than an action item). QC_VERBOSE=1 overrides it everywhere."""
    if os.environ.get("QC_VERBOSE"):
        truncate = False
    visible_tag = re.sub(r'\x1b\[[0-9;]*m', '', tag)
    head = "  %s%s %-*s %s" % (tag, " " * max(0, tag_w - len(visible_tag)), rid_w, rid, title)
    if not evidence:
        return head
    ev = _clean(evidence)
    one = head + " — " + ev
    w = _width()
    if _plain() or len(re.sub(r'\x1b\[[0-9;]*m', '', one)) <= w:
        return one
    if truncate:
        room = w - len(re.sub(r'\x1b\[[0-9;]*m', '', head)) - 4
        if room < 16:
            return head
        return head + " — " + ev[:room].rstrip() + "…"
    hang = 2 + tag_w + 1 + rid_w + 1
    return "\n".join([head + " —"] + wrap(evidence, indent=hang, first_prefix=" " * hang))


def item(rid, text, bullet="     * ", rid_w=6):
    """One '     * RID  text' list item, wrapped under its text column."""
    first = "%s%-*s %s" % (bullet, rid_w, rid, "")
    hang = len(first)
    return "\n".join(wrap(text, indent=hang, first_prefix=first))


def main(argv):
    """`python3 -I fmt.py < summary.txt` re-renders a captured summary."""
    print(render(sys.stdin.read()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
