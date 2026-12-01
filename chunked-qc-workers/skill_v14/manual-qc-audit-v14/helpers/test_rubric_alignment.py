#!/usr/bin/env python3
"""
Rubric-drift test: every option in the shipped rubric CSV must have an owner.

The rubric moves faster than the kit. V13e -> V14 -> V19 -> V20 -> V21 in about two weeks;
V20 deleted {EV1}, redefined {EV2} and moved the off-path marker to {VU5}, and five
dimensions were still emitting label strings that no longer existed in the CSV. Nothing
told us except a line-by-line diff done by hand.

This test does that diff automatically. For every `[Fail - ...]` / `[Non-Fail - ...]`
option in the ANSWER-OPTION column of `rubric/V21_rubric.csv`, assert one of:

  * some `*_finder.py` emits that exact string, or
  * the option is in OWNED_ELSEWHERE below with a reason (it lives in the form, or it
    can only be answered by a boot).

When a new CSV lands, this suite goes red and names the options that moved. Fix the
finders, or add the option here with the reason it cannot be static.

V21 (2026-11-25) moved two options from [Fail - ...] to [Non-Fail - ...] (EV5 Tier Not
Recorded, RB1 Intended-Path Not Modeled) but left the old [Fail - ...] spelling in the
errorCategories column. The answer option is what a QC reviewer selects, so only that
column defines an option here; a label that survives in another column alone is a defect
in the CSV, pinned in KNOWN_STALE_CATEGORY_LABELS so the suite goes red when it is fixed.

Run:  python3 -I test_rubric_alignment.py
"""
import os, re, sys, glob, io, csv

HERE = os.path.dirname(os.path.abspath(__file__))
RUBRIC = os.path.join(HERE, "..", "rubric", "V21_rubric.csv")

# Options no static finder can own, each with the reason. Keep this list SHORT and
# justified: an entry here is a promise that a human or a boot answers it instead.
OWNED_ELSEWHERE = {
    "[Fail - Incorrect Vulnerability Selected]":
        "the form's Vulnerability Type dropdown is not in the bundle — format_finder emits it "
        "as a standing manual item instead",
}

# The official cyber_quality_check runs custom dimensions that are NOT in the V20 CSV
# (F6, VU6, EV3, EV4, EV7 and its own "EN5 = Leftover Harness/Seeder Endpoint Exposure",
# a naming collision with V19's official EN5). custom_finder owns them, and only it may
# emit these labels -- any OTHER finder emitting an undefined label is drift.
CUSTOM_CHECKER_LABELS = {
    "[Fail - Authoring Narration Leak]":         "custom_finder.py",   # F6
    "[Fail - Decoy Format or Placement]":        "custom_finder.py",   # VU6
    "[Fail - Credit Narrower Than Acceptance]":  "custom_finder.py",   # EV3
    "[Fail - Too Easy For Pass@k]":              "custom_finder.py",   # EV4
    "[Fail - Verifier Not Crash-Safe]":          "custom_finder.py",   # EV7
    "[Fail - Leftover Harness/Seeder Endpoint]": "custom_finder.py",   # cqc's own EN5
    "[Fail - Technique Mismatch]":               "trial_finder.py",    # EV6
    "[Fail - Unfair Trial]":                     "trial_finder.py",    # TR4
    "[Fail - No Trials]":                        "trial_finder.py",    # EV6/TR4 precondition
}

# Labels the V21 CSV still spells the V20 way in its errorCategories column, although the
# answer option is now a Non-Fail. They are NOT rubric options: a finder emitting one is drift.
KNOWN_STALE_CATEGORY_LABELS = {
    "[Fail - Tier Not Recorded]":
        "EV5 — the answer option is [Non-Fail - Tier Not Recorded] (score 3)",
    "[Fail - Intended-Path Not Modeled]":
        "RB1 — the answer option is [Non-Fail - Intended-Path Not Modeled] (score 3)",
}

PASS = FAIL = 0


def ck(name, cond, detail=""):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(f"  {'ok  ' if cond else 'FAIL'} {name}{'' if cond else ' — ' + detail}")


def rubric_options(path):
    """([(dimension, option)] from the ANSWER-OPTION column, in CSV order, de-duplicated;
    {labels found in some other column that match no answer option})."""
    out, elsewhere, cur = [], set(), ""
    lab = re.compile(r"\[(?:Fail|Non-Fail)[^\]]*\]")
    with io.open(path, encoding="utf-8", errors="replace", newline="") as fh:
        rows = list(csv.reader(fh))
    head = rows[0] if rows else []
    opt_col = head.index("answerOptionText") if "answerOptionText" in head else None
    for row in rows[1:]:
        if len(row) > 1 and row[1].strip():
            cur = row[1].strip()
        for i, cell in enumerate(row):
            for m in lab.finditer(cell):
                if opt_col is None or i == opt_col:
                    if (cur, m.group(0)) not in out:
                        out.append((cur, m.group(0)))
                else:
                    elsewhere.add(m.group(0))
    return out, elsewhere - {o for _d, o in out}


def finder_blob():
    blob = {}
    for f in sorted(glob.glob(os.path.join(HERE, "*_finder.py"))):
        blob[os.path.basename(f)] = io.open(f, encoding="utf-8", errors="replace").read()
    return blob


def main():
    ck("the rubric CSV ships with the kit", os.path.isfile(RUBRIC), RUBRIC)
    if not os.path.isfile(RUBRIC):
        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1)

    opts, stale_cols = rubric_options(RUBRIC)
    ck("the CSV parses into options", len(opts) >= 30, f"only {len(opts)} found")
    known = set(KNOWN_STALE_CATEGORY_LABELS)
    ck("a label outside the answer-option column that matches no option is a KNOWN CSV defect",
       stale_cols == known,
       "unexpected: %s; pinned but gone from the CSV: %s"
       % (sorted(stale_cols - known), sorted(known - stale_cols)))

    blob = finder_blob()
    joined = "\n".join(blob.values())

    orphans = []
    for dim, opt in opts:
        if opt in joined or opt in OWNED_ELSEWHERE:
            continue
        orphans.append((dim, opt))
    ck("every rubric option is emitted by a finder or owned elsewhere",
       not orphans,
       "; ".join(f"{d.split('}')[0]}}} {o}" for d, o in orphans[:6]))

    # the reverse drift: a finder emitting a label the rubric no longer has
    rubric_set = {o for _d, o in opts}
    # Only LABELS THE FINDER EMITS count -- a `"label": "[...]"` or `failmode="[...]"`
    # assignment. Prose in a module docstring that names an option is documentation, not
    # drift, and a label may group several options with " / ".
    stale = set()
    _emit = re.compile(r'(?:"label"\s*:|failmode\s*=|"sub_label"\s*:)\s*(?:r?")([^"]+)"')
    for name, text in blob.items():
        emitted = []
        for m in _emit.finditer(text):
            emitted += re.findall(r"\[(?:Fail|Non-Fail) - [^\]]+\]", m.group(1))
        for lab in emitted:
            if lab in rubric_set or lab in OWNED_ELSEWHERE:
                continue
            if CUSTOM_CHECKER_LABELS.get(lab) == name:
                continue        # a cyber_quality_check custom dimension, owned by custom_finder
            stale.add(f"{name}: {lab}")
    ck("no finder emits a label the rubric does not define",
       not stale, "; ".join(sorted(stale)[:6]))

    # every exemption must still be a real rubric option, or it is dead weight
    dead = [o for o in OWNED_ELSEWHERE if o not in rubric_set]
    ck("every OWNED_ELSEWHERE entry is still in the rubric", not dead, "; ".join(dead))

    unowned = [l for l, owner in CUSTOM_CHECKER_LABELS.items()
               if l not in blob.get(owner, "")]
    ck("every custom-checker label is still emitted by its owning finder",
       not unowned, "; ".join(sorted(unowned)))

    print(f"\n{PASS} passed, {FAIL} failed  ({len(opts)} rubric options checked)")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
