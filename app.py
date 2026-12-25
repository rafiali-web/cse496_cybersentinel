"""CyberSentinel: start with  python app.py  and open http://127.0.0.1:5000"""
import hmac
import secrets

from flask import Flask, abort, g, render_template, request, session

import config
from core import MODULE_PAGES
from database import db
from modules import attack_path
from modules import risk_assessment as risk
from pages import account, analysis, assets, incidents, overview, practice, results

app = Flask(__name__)
app.config.update(SECRET_KEY=config.secret_key(), MAX_CONTENT_LENGTH=config.MAX_UPLOAD_MB * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
app.teardown_appcontext(db.close)
db.init()
for page in (account, overview, assets, incidents, analysis, practice, results):
    app.register_blueprint(page.bp)

MENU = [("Overview", [("overview.dashboard", "Dashboard"), ("assets.asset_list", "Assets"), ("incidents.incident_list", "Incidents")]),
        ("Analyse", [("analysis.vulnerability_page", "Vulnerability"), ("analysis.password_page", "Passwords"), ("analysis.network_page", "Network"),
                     ("analysis.web_page", "Web"), ("analysis.forensics_page", "Forensics")]),
        ("Results", [("results.findings_page", "Findings"), ("results.reports_page", "Reports"), ("results.evaluation_page", "Evaluation")]),
        ("Demonstrate", [("overview.story", "Attack story"), ("practice.site", "Practice website")])]


@app.before_request
def protect():
    """Load the user, and refuse any form that did not come from this site."""
    g.user = db.one("SELECT id, username, email FROM users WHERE id = ?", session["uid"]) if "uid" in session else None
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and not hmac.compare_digest(session["csrf"].encode(), request.form.get("csrf", "").encode()):
        abort(400, "This form has expired. Go back, reload the page and try again.")


@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'"
    if request.endpoint != "static":
        r.headers["Cache-Control"] = "no-store"
    return r


@app.context_processor
def shared():
    out = {"user": g.get("user"), "csrf": session.get("csrf", ""), "names": risk.MODULE_NAMES, "module_pages": MODULE_PAGES, "techniques": attack_path.TECHNIQUES,
           "urgent": risk.URGENT, "menu": MENU, "database": "MySQL" if db.engine == "mysql" else "SQLite", "open_cases": 0}
    if out["user"]:
        out["open_cases"] = db.one("SELECT COUNT(*) AS n FROM incidents WHERE user_id = ? AND status IN ('open', 'investigating')", g.user["id"])["n"]
    return out


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
def problem(e):
    text = {404: "That page or record does not exist.", 405: "Open this page from the menu instead.", 413: f"The file is larger than {config.MAX_UPLOAD_MB} MB."}.get(e.code, e.description)
    return render_template("error.html", text=text), e.code


if __name__ == "__main__":
    print(f"\n  CyberSentinel is running with {'MySQL' if db.engine == 'mysql' else 'SQLite'}.\n  Open http://127.0.0.1:5000 in your browser. Stop with Ctrl+C.\n")
    app.run(host="127.0.0.1", port=5000, threaded=True)
