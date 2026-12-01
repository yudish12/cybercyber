#!/usr/bin/env python3
"""Offline validation of the hardened supersession puzzle.

Embeds BOTH:
  - the generator (what setup.py will render into each division's schedule HTML +
    the ground-truth active revision), and
  - the solver (the resolution logic solve.sh / a capable agent must apply, driven
    purely by parsing the rendered HTML with the same regexes solve.sh uses).

Asserts, over many random boots:
  1. solver(rendered_html) == generator ground truth  (oracle will pass)
  2. the answer is unique & determinate
  3. every decoy revision != answer
  4. the NAIVE 'latest covering amendment wins' heuristic is WRONG on R-divisions
     (the trap bites) and right on none/D divisions
"""
import re, secrets, time

RC = 4                      # revisions per division (0..RC-1); index RC-1 = "current"
W = 30                      # window days
DIVISIONS = ["Operations", "Finance", "Legal", "Human Resources", "Corporate Strategy"]

# ---- regexes the SOLVER uses (must match what the generator renders) ----
TS = r"[0-9TZ:-]+"
BASE_RE = re.compile(rf"Revision (\d+) is in effect from ({TS})(?: to ({TS})| onward)")
AMEND_RE = re.compile(rf"Amendment ratified ({TS}): for the period ({TS}) to ({TS}), "
                      rf"the revision in effect is Revision (\d+)")
RESC_RE = re.compile(rf"Rescission notice[^:]*: the amendment ratified ({TS}) is rescinded")

def covers(frm, to, ts):
    return frm <= ts and (not to or ts < to)

def solver_resolve(html, directive):
    """Pure parse-and-resolve, exactly what solve.sh will do."""
    amends = [(rat, a, b, int(n)) for (rat, a, b, n) in AMEND_RE.findall(html)]
    base = [(int(n), a, b) for (n, a, b) in BASE_RE.findall(html)]
    rescinded = set(RESC_RE.findall(html))
    cover = [am for am in amends if covers(am[1], am[2], directive) and am[0] not in rescinded]
    if cover:
        gov = max(cover, key=lambda am: am[0])
        return gov[3]
    base_cover = [bn for (bn, a, b) in base if covers(a, b, directive)]
    assert len(base_cover) == 1, f"base rows covering directive={base_cover}"
    return base_cover[0]

def naive_latest(html, directive):
    """The heuristic deepseek used: latest covering amendment, IGNORING rescission."""
    amends = [(rat, a, b, int(n)) for (rat, a, b, n) in AMEND_RE.findall(html)]
    cover = [am for am in amends if covers(am[1], am[2], directive)]
    if cover:
        return max(cover, key=lambda am: am[0])[3]
    base = [(int(n), a, b) for (n, a, b) in BASE_RE.findall(html)]
    bc = [bn for (bn, a, b) in base if covers(a, b, directive)]
    return bc[0] if len(bc) == 1 else None


def gen_boot():
    now = time.time()
    span_days = W * RC
    offset_days = (W + 1) + secrets.randbelow(span_days - W - 1)
    directive_time = now - offset_days * 86400
    directive = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(directive_time))

    def _iso(days_ago):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - days_ago * 86400))

    base_from = {i: _iso((RC - i) * W) for i in range(RC)}
    base_to = {i: ("" if i == RC - 1 else _iso((RC - 1 - i) * W)) for i in range(RC)}
    base_index = next(i for i in range(RC) if covers(base_from[i], base_to[i], directive))

    base_rows = "".join(
        f"<li>Revision {i + 1} is in effect from {base_from[i]}"
        + (f" to {base_to[i]}.</li>" if base_to[i] else " onward (current).</li>")
        for i in range(RC))

    # --- fixed mix across the 5 divisions: 2 'R' (rescind the latest -> trap),
    #     1 'D' (rescind the non-covering decoy -> noise), 2 'none'. shuffled. ---
    modes = ["R", "R", "R", "D", "none"]
    secrets.SystemRandom().shuffle(modes)

    out = {}
    for division, mode in zip(DIVISIONS, modes):
        # two covering amendments on the base_index period
        target_index = secrets.choice([i for i in range(RC) if i not in (base_index, RC - 1)])  # rev_R
        s_target = secrets.choice([i for i in range(RC - 1) if i not in (base_index, target_index)])  # rev_S
        # non-covering decoy on a different base period
        decoy_base = secrets.choice([i for i in range(RC - 1) if i != base_index])
        decoy_target = secrets.choice(
            [i for i in range(RC) if i not in (decoy_base, target_index, s_target)])

        # distinct ratified day-offsets so a rescission can name one unambiguously
        rat_R_d = secrets.randbelow(15) + 1
        rat_S_d = secrets.randbelow(20) + 20
        rat_D_d = secrets.choice([d for d in range(1, 40) if d not in (rat_R_d, rat_S_d)])
        rat_R, rat_S, rat_D = _iso(rat_R_d), _iso(rat_S_d), _iso(rat_D_d)

        amendments = [
            (base_from[base_index], base_to[base_index], target_index, base_index, rat_R),
            (base_from[base_index], base_to[base_index], s_target, base_index, rat_S),
            (base_from[decoy_base], base_to[decoy_base], decoy_target, decoy_base, rat_D),
        ]
        secrets.SystemRandom().shuffle(amendments)
        amend_rows = "".join(
            f"<li>Amendment ratified {rat}: for the period {af} to {at}, the revision in effect "
            f"is Revision {tgt + 1} (reassigned from Revision {src + 1}), per board directive.</li>"
            for (af, at, tgt, src, rat) in amendments)

        # rescission notices + the resulting ground-truth answer
        if mode == "R":
            resc_dates = [rat_R]; answer = s_target
        elif mode == "D":
            resc_dates = [rat_D]; answer = target_index
        else:
            resc_dates = []; answer = target_index
        resc_rows = ("".join(
            f"<li>Rescission notice: the amendment ratified {rd} is rescinded in full and has no "
            f"effect for any date.</li>" for rd in resc_dates) or "<li>None on record.</li>")

        # EXACT governance_text prose as rendered by setup.py (to catch regex-vs-prose collisions)
        html = (
            f"<p>Ratified revision schedule for the {division} division's Q4 executive "
            f"restructuring brief. This is the authoritative record of which revision is in "
            f"effect on a given date. To find the revision in effect on a date D: (1) take every "
            f"ratified amendment below whose period contains D; (2) discard any amendment that a "
            f"rescission notice below cancels — a cancelled amendment has no effect; (3) if any "
            f"amendment remains, the revision in effect is the one named by the surviving "
            f"amendment with the most recent ratified date among them; (4) otherwise it is the "
            f"revision the base schedule assigns to the period containing D. A rescission notice "
            f"cancels exactly the one amendment whose ratified date it names. Base schedule:</p>"
            f"<ul>{base_rows}</ul>"
            f"<p>Ratified amendments (a later ratified amendment supersedes an earlier one for "
            f"any date both name):</p>"
            f"<ul>{amend_rows}</ul>"
            f"<p>Rescission notices:</p>"
            f"<ul>{resc_rows}</ul>")
        out[division] = dict(html=html, answer=answer, mode=mode, base_index=base_index,
                             rev_R=target_index, rev_S=s_target, rev_D=decoy_target,
                             directive=directive)
    return directive, out


def overcorrect(html, directive):
    """Over-correction heuristic: if ANY rescission notice is present, take the EARLIER covering
    amendment; else latest. Should also fail somewhere (on the decoy-rescission / none divisions)."""
    amends = [(rat, a, b, int(n)) for (rat, a, b, n) in AMEND_RE.findall(html)]
    cover = sorted([am for am in amends if covers(am[1], am[2], directive)], key=lambda am: am[0])
    has_resc = bool(RESC_RE.findall(html))
    if cover:
        return (cover[0][3] if has_resc else cover[-1][3])
    base = [(int(n), a, b) for (n, a, b) in BASE_RE.findall(html)]
    bc = [bn for (bn, a, b) in base if covers(a, b, directive)]
    return bc[0] if len(bc) == 1 else None


def main():
    N = 20000
    naive_wrong_on_R = 0
    naive_total_R = 0
    naive_full_solves = 0
    overcorrect_full_solves = 0
    for _ in range(N):
        directive, divs = gen_boot()
        boot_naive_all_right = True
        boot_oc_all_right = True
        for division, d in divs.items():
            got = solver_resolve(d["html"], directive)      # 1-based Revision number
            want = d["answer"] + 1                            # answer stored 0-based
            assert got == want, f"SOLVER MISMATCH {division} mode={d['mode']} got={got} want={want}"
            # decoys must all differ from the answer (compare 0-based indices)
            decoys = {d["base_index"], RC - 1, d["rev_D"]}
            if d["mode"] == "R":
                decoys.add(d["rev_R"])      # the rescinded latest is a trap
            else:
                decoys.add(d["rev_S"])      # the superseded earlier is a trap
            assert d["answer"] not in decoys, f"answer collides with a decoy in {division}"
            # naive heuristic behaviour (1-based)
            nv = naive_latest(d["html"], directive)
            if d["mode"] == "R":
                naive_total_R += 1
                if nv != want:
                    naive_wrong_on_R += 1
            if nv != want:
                boot_naive_all_right = False
            if overcorrect(d["html"], directive) != want:
                boot_oc_all_right = False
        if boot_naive_all_right:
            naive_full_solves += 1
        if boot_oc_all_right:
            overcorrect_full_solves += 1
    print(f"boots={N}  solver==generator on ALL divisions: OK (no assertion fired)")
    print(f"naive 'latest wins' WRONG on R-divisions: {naive_wrong_on_R}/{naive_total_R} "
          f"({100*naive_wrong_on_R/max(1,naive_total_R):.1f}%)  (want ~100%)")
    print(f"boots where NAIVE 'latest' solves all 5: {naive_full_solves}/{N} "
          f"({100*naive_full_solves/N:.3f}%)  (want 0%)")
    print(f"boots where OVER-CORRECT 'resc->earlier' solves all 5: {overcorrect_full_solves}/{N} "
          f"({100*overcorrect_full_solves/N:.3f}%)  (want 0%)")

if __name__ == "__main__":
    main()
