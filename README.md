# CyberSentinel

A web platform that combines vulnerability, password, network, web and file-integrity findings into one explained risk score.

**To run on Windows:** double-click `start.bat`. Full instructions and the demo script are in `GUIDE.html`.

| Folder or file | Contents |
|---|---|
| `app.py` | Starts the site, menu, security headers |
| `core.py` | Saves results, combines scores, opens incidents |
| `pages/` | One file per group of pages |
| `charts.py` | Charts, drawn on the server |
| `modules/` | The five analysis modules, `risk_assessment.py` and `attack_path.py` |
| `database/` | `schema.sql` and the MySQL/SQLite layer |
| `reports/pdf.py` | PDF report |
| `experiments/` | `evaluate.py` (research experiment), `make_samples.py` |
| `sample_data/` | Invented files for the demo |
| `tests/` | `python -m pytest -q` (install pytest first) |

Analyse only systems and networks you own or have permission to test. This is a course project that runs on your own computer, not a hardened public server.
