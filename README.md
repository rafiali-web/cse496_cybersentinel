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
# CyberSentinel

**A web platform that combines security evidence into one explained risk score.**

Security tools give separate warnings. CyberSentinel reads evidence from several of them, looks for warning signs, and shows which computer to check first and why. It was made for the CSE496 course.

It analyses files that you upload. It does not attack, scan or watch any computer by itself.

## What you need

- Windows 10 or 11 (macOS and Linux should also work)
- Python 3.10 or newer, from [python.org](https://www.python.org/downloads/)
- XAMPP, for MySQL (optional: without MySQL, the website uses SQLite)
- A web browser

## Start the website

### First time

1. **Install Python.** Tick **Add python.exe to PATH** in the installer.
2. **Download the project.** On GitHub, choose **Code > Download ZIP**, then extract it.
3. **Start MySQL (optional).** Open the XAMPP Control Panel and click **Start** next to **MySQL**. The database and tables are created for you.
4. **Open a terminal in the folder that contains `app.py`** and run these commands one at a time:

   ```
   python -m venv venv
   venv\Scripts\python -m pip install -r requirements.txt
   venv\Scripts\python app.py
   ```

   On macOS or Linux, use `venv/bin/python` instead of `venv\Scripts\python`.

5. **Open** `http://127.0.0.1:5000` in your browser and create an account.

| Command | What it does |
|---|---|
| `python -m venv venv` | Creates a separate place for this project's packages |
| `pip install -r requirements.txt` | Installs the packages the website needs |
| `python app.py` | Starts the website |

### Every other time

Start MySQL in XAMPP if you use it, then run:

```
venv\Scripts\python app.py
```

Keep the terminal open while you use the website. Press **Ctrl+C** to stop it.

## Use the website step by step

These steps use the invented demo files in the `sample_data` folder. In every step, enter `192.168.232.149` as the system.

| Step | What to do | What it does | Score |
|---|---|---|---|
| 1 | **Assets > Add an asset** | Registers the computer you want to protect | |
| 2 | **Vulnerability > New scan**, upload `vulnerability_scan.xml` | Finds old and unsafe software in an Nmap scan | 42 |
| 3 | **Network > New capture**, upload `demo_traffic.pcap` | Finds port scans, repeated logins and large transfers | 90 |
| 4 | **Web > New log**, upload `demo_access.log` | Finds attacks such as SQL injection in a website log | 98 |
| 5 | **Forensics > Compare two files**, choose `config_original.php`, then `config_changed.php` | Compares SHA-256 values and shows which lines changed | 100 |
| 6 | **Dashboard** | Shows the combined score and the reason for every point | |
| 7 | **Incidents** | Shows the case that opened by itself, its timeline and response steps | |
| 8 | **Findings** | Lets you confirm real problems and dismiss false alarms | |
| 9 | **Reports** | Creates a PDF report | |

The vulnerability page finds the system's address in the scan, so step 2 does not ask for it.

**Quick demo:** open **Attack story** and press the button in each step. It needs no files.

## Other pages

- **Passwords:** checks password strength, creates strong passwords and shows why salted hashing matters. Passwords typed there are not saved.
- **Practice website:** compares an unsafe and a safe page during SQL injection. It uses its own temporary database.
- **Evaluation:** shows the results of the research experiment.

## How the score works

1. The most serious finding gives the starting points: low 10, medium 30, high 50, critical 70.
2. If there are only weaknesses and no suspicious activity or file change, the score drops by 40%.
3. Each further module with a medium or higher finding adds 8.
4. Suspicious activity aimed at a service with a known weakness adds 12.
5. File changes on a system with suspicious activity add 15.
6. The highest possible score is 100. An incident opens at 69 or more.

## Research result

We compared two methods on 600 simulated systems. Method A uses the worst single finding. Method B combines findings from all modules.

| Measure | A: single finding | B: combined |
|---|---|---|
| Accuracy | 52% | **76%** |
| False-positive rate | 57% | **26%** |
| Attacks found | **85%** | 81% |

Combining findings gave fewer false alarms but missed slightly more attacks. The systems were simulated, so results on real networks will differ. To repeat the experiment, run `venv\Scripts\python experiments\evaluate.py`.

## Built with

Python, Flask, MySQL or SQLite, Pandas, ReportLab, HTML, CSS, Bootstrap and JavaScript.

## Project folders

| Folder or file | Contents |
|---|---|
| `app.py` | Starts the website |
| `core.py` | Saves results, combines scores and opens incidents |
| `pages/` | The website's pages |
| `modules/` | The analysis modules and scoring rules |
| `templates/`, `static/` | HTML, styles and scripts |
| `database/` | Database tables and connection |
| `reports/` | PDF report |
| `experiments/` | Research experiment |
| `sample_data/` | Invented demo files |
| `tests/` | Automated tests |

## Common problems

| Problem | Fix |
|---|---|
| `python` is not recognised | Install Python again with the PATH box ticked, then reopen the terminal |
| `requirements.txt` is not found | Open the terminal in the folder that contains `app.py` |
| The menu says SQLite, not MySQL | Start MySQL in XAMPP, then restart the website |
| MySQL has a password | Add it to `DB_PASSWORD` in `config.py`, but do not upload that file to GitHub |

## Limits and safe use

- Findings are warning signs, not proof of an attack. A person must confirm them.
- The website uses fixed rules and a short list of known weak versions, so it can miss problems.
- Analyse only systems and networks that you own or have permission to test.
- Run it on your own computer. It is a course project, not a hardened public website.
