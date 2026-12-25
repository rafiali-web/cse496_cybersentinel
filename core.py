"""Shared logic: saving results, combining them into risk, and opening incidents."""
import datetime as dt
import json
import os
import re
from collections import defaultdict
from functools import wraps

from flask import g, redirect, request, url_for

import config
from database import db
from modules import attack_path
from modules import risk_assessment as risk

SAMPLES = os.path.join(config.BASE, "sample_data")
SAMPLE_SYSTEM = "192.168.56.20"
NAME = re.compile(r"[A-Za-z0-9_.:-]{1,80}")
MODULE_PAGES = {"vulnerability": "analysis.vulnerability_page", "password": "analysis.password_page", "network": "analysis.network_page",
                "web": "analysis.web_page", "forensics": "analysis.forensics_page"}


def now():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def utc_now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def login_required(view):
    @wraps(view)
    def inner(*args, **kw):
        return view(*args, **kw) if g.user else redirect(url_for("account.login"))
    return inner


def log(action):
    """Write one line to the user's activity log."""
    db.run("INSERT INTO activity (user_id, action, created_at) VALUES (?, ?, ?)", g.user["id"], action[:250], now())


def save(module, system, filename, details, findings):
    """Store one analysis and its findings, then update scores and incidents. Returns the analysis id."""
    aid = db.run("INSERT INTO analyses (user_id, module, system_name, filename, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                 g.user["id"], module, system[:80], filename[:200], json.dumps(details), now())
    for f in findings:
        db.run("INSERT INTO findings (analysis_id, user_id, module, system_name, code, kind, title, level, port, evidence, recommendation, status, seen, created_at) "
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", aid, g.user["id"], module, (f["system"] or system)[:80], f["code"], f["kind"], f["title"][:200],
               f["level"], f["port"], f["evidence"], f["recommendation"], "potential", f["seen"], now())
    log(f"Analysed {filename} with {risk.MODULE_NAMES[module]}: {len(findings)} finding(s)")
    update_scores(f"{risk.MODULE_NAMES[module]}: {filename}")
    db.commit()
    return aid


def current_findings():
    """Findings from the latest analysis of each kind, so uploading a file twice does not raise the risk."""
    latest = {}
    for a in db.rows("SELECT id, module, system_name, filename FROM analyses WHERE user_id = ? ORDER BY id", g.user["id"]):
        latest[(a["module"], a["system_name"], a["filename"] if a["module"] == "forensics" else "")] = a["id"]
    keep = set(latest.values())
    return [f for f in db.rows("SELECT * FROM findings WHERE user_id = ? ORDER BY id DESC", g.user["id"]) if f["analysis_id"] in keep]


def worst_first(findings):
    return sorted(findings, key=lambda f: -risk.POINTS[f["level"]])


def assess():
    """Risk of every system, highest first. Dismissed findings do not count."""
    systems = defaultdict(list)
    for f in current_findings():
        systems[f["system_name"]].append(f)
    assets = {a["address"]: a for a in db.rows("SELECT * FROM assets WHERE user_id = ?", g.user["id"])}
    out = []
    for name, all_f in systems.items():
        live = worst_first([f for f in all_f if f["status"] != "dismissed"])
        score, why = risk.combined(live)
        cells = {m: next((f["level"] for f in live if f["module"] == m), "") for m in risk.MODULE_NAMES}
        out.append({"name": name, "asset": assets.get(name), "score": score, "level": risk.level_of(score), "why": why, "single": risk.independent(live), "findings": live,
                    "dismissed": len(all_f) - len(live), "modules": [m for m in cells if cells[m]], "cells": cells, "path": attack_path.path(live),
                    "actions": list(dict.fromkeys(f["recommendation"] for f in live)), "confirmed": sum(f["status"] == "confirmed" for f in live)})
    order = {"High": 0, "Medium": 1, "Low": 2}
    return sorted(out, key=lambda s: (-s["score"], order.get((s["asset"] or {}).get("importance"), 1)))


def set_evidence(iid, findings):
    db.run("DELETE FROM incident_evidence WHERE incident_id = ?", iid)
    for f in findings:
        db.run("INSERT INTO incident_evidence (incident_id, finding_id) VALUES (?, ?)", iid, f["id"])


def open_incident(system, by_hand=False):
    iid = db.run("INSERT INTO incidents (user_id, system_name, title, risk_score, status, notes, steps_done, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 g.user["id"], system["name"], attack_path.describe(system["findings"]), system["score"], "open", "", "", now(), now())
    set_evidence(iid, system["findings"])
    log(f"Incident {iid} opened {'by hand' if by_hand else 'automatically'} for {system['name']} at score {system['score']}")
    return iid


def update_scores(reason):
    """Record changed scores, open an incident for an urgent system, and refresh open ones."""
    for s in assess():
        last = db.one("SELECT score FROM score_history WHERE user_id = ? AND system_name = ? ORDER BY id DESC LIMIT 1", g.user["id"], s["name"])
        if not last or last["score"] != s["score"]:
            db.run("INSERT INTO score_history (user_id, system_name, score, reason, created_at) VALUES (?, ?, ?, ?, ?)", g.user["id"], s["name"], s["score"], reason[:200], now())
        case = db.one("SELECT id, risk_score FROM incidents WHERE user_id = ? AND system_name = ? AND status IN ('open', 'investigating') ORDER BY id DESC LIMIT 1", g.user["id"], s["name"])
        if case:
            old = {e["finding_id"] for e in db.rows("SELECT finding_id FROM incident_evidence WHERE incident_id = ?", case["id"])}
            if old != {f["id"] for f in s["findings"]} or case["risk_score"] != s["score"]:
                set_evidence(case["id"], s["findings"])
                db.run("UPDATE incidents SET risk_score = ?, title = ?, updated_at = ? WHERE id = ?", s["score"], attack_path.describe(s["findings"]), now(), case["id"])
        elif s["score"] >= risk.URGENT:
            known = {e["finding_id"] for e in db.rows("SELECT e.finding_id FROM incident_evidence e JOIN incidents i ON i.id = e.incident_id WHERE i.user_id = ? AND i.system_name = ?", g.user["id"], s["name"])}
            if any(f["id"] not in known for f in s["findings"] if f["kind"] != "weakness"):      # do not reopen a closed case without new evidence
                open_incident(s)


def history_of(system):
    return db.rows("SELECT score, reason, created_at FROM score_history WHERE user_id = ? AND system_name = ? ORDER BY id", g.user["id"], system)


def clear_results(everything=True):
    uid = g.user["id"]
    db.run("DELETE FROM incident_evidence WHERE incident_id IN (SELECT id FROM incidents WHERE user_id = ?)", uid)
    for table in ("incidents", "findings", "analyses", "score_history", "practice_log") + (("assets",) if everything else ()):
        db.run(f"DELETE FROM {table} WHERE user_id = ?", uid)      # table names come from this fixed list only


def upload(field="file", kinds=()):
    f = request.files.get(field)
    if not f or not f.filename:
        raise ValueError("Choose a file first.")
    name = os.path.basename(f.filename.replace("\\", "/"))[:200]
    if kinds and os.path.splitext(name)[1].lower() not in kinds:
        raise ValueError(f"This page accepts {', '.join(kinds)} files. You chose {name}.")
    return name, f.read()


def system_name(field="system"):
    s = request.form.get(field, "").strip()
    if not NAME.fullmatch(s):
        raise ValueError("Enter the system's IP address or name, using letters, numbers, dots or dashes.")
    return s


def sample(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


def safe_back(default):
    """Return to the page a form came from, but never to another website."""
    back = request.form.get("back", "")
    return back if back.startswith("/") and not back.startswith(("//", "/\\")) and "\n" not in back else default
