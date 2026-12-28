"""Every web rule must find its bad example and stay silent on the good one."""

import re

import pytest

from suspectra.cache import Cache
from suspectra.engines import Opengrep
from suspectra.engines.opengrep import OUR_RULES
from suspectra.findings import Status
from suspectra.runner import scan

pytestmark = pytest.mark.engines

JS = {
    "express-command-injection": ("cp.exec('ping ' + req.query.h)", "cp.execFile('ping', [req.query.h])"),
    "express-sql-injection": (
        "db.query(`select * from t where a = '${req.body.a}'`)",
        "db.query('select * from t where a = $1', [req.body.a])",
    ),
    "nosql-injection": ("User.findOne(req.body)", "User.findOne({ name: String(req.body.name) })"),
    "path-traversal": (
        "fs.readFile('up/' + req.params.f, go)",
        "fs.readFile('up/' + path.basename(req.params.f), go)",
    ),
    "server-side-request": ("fetch(req.query.url)", "fetch('https://api.example.com/x')"),
    "open-redirect": ("res.redirect(req.query.next)", "res.redirect('/home')"),
    "request-in-page": ("res.send(`<b>${req.query.q}</b>`)", "res.send(`<b>${escapeHtml(req.query.q)}</b>`)"),
    "raw-html": ("box.innerHTML = comment", "box.textContent = comment"),
    "request-as-code": ("eval(req.body.sum)", "JSON.parse(req.body.sum)"),
    "login-token-not-checked": ("req.user = jwt.decode(token)", "req.user = jwt.verify(token, key)"),
    "login-secret-in-code": ("jwt.sign(user, 'my-example-word')", "jwt.sign(user, process.env.JWT)"),
    "guessable-token": (
        "const resetToken = Math.random().toString(36)",
        "const resetToken = crypto.randomUUID(); const colour = Math.random()",
    ),
    "any-site-with-login": (
        "app.use(cors({ origin: true, credentials: true }))",
        "app.use(cors({ origin: 'https://example.com', credentials: true }))",
    ),
    "certificate-check-off": (
        "https.get(u, { rejectUnauthorized: false })",
        "https.get(u, { rejectUnauthorized: true })",
    ),
}
PY = {
    "python-command-injection": (
        "os.system('ping ' + request.args['h'])",
        "subprocess.run(['ping', request.args['h']])",
    ),
    "python-sql-injection": (
        "db.execute(f\"select * from t where a = '{request.form['a']}'\")",
        "db.execute('select * from t where a = ?', (request.form['a'],))",
    ),
    "python-request-as-code": ("eval(request.args['x'])", "int(request.args['x'])"),
    "python-debug-mode": ("app.run(debug=True)", "app.run()"),
}


def test_every_rule_has_examples():
    ids = re.findall(r"^  - id: (\S+)", (OUR_RULES / "web.yml").read_text("utf-8"), re.M)
    assert sorted(ids) == sorted([*JS, *PY])


def test_rules_find_bad_code_and_leave_good_code_alone(write):
    files = {}
    for rule, (bad, good) in JS.items():
        for name, line in (("bad", bad), ("good", good)):
            files[f"{name}/{rule}.js"] = f"app.post('/', async (req, res) => {{\n  {line};\n}});\n"
    for rule, (bad, good) in PY.items():
        for name, line in (("bad", bad), ("good", good)):
            files[f"{name}/{rule}.py"] = f"def page():\n    {line}\n"
    report = scan(write(files), "scan", cache=Cache(enabled=False), engines=[Opengrep()])
    assert report.engines[0].status is Status.CHECKED, report.engines[0].reasons
    found = {
        (f.path.split("/")[0], f.path.split("/")[1].rsplit(".")[0], s.rule)
        for f in report.findings
        for s in f.sources
    }
    assert {rule for folder, name, rule in found if folder == "bad" and name == rule} == {*JS, *PY}
    assert not {f for f in found if f[0] == "good"}
