"""工場間物流フローマップのサーバー。

- ログインした人だけがダッシュボードを見られる
- 管理者は「アカウント管理」画面でアカウントを追加・変更できる
- データの変更をサーバーへ保存するときは、本人のパスワードをもう一度入力する
- ログイン・アカウント操作・データ変更の内容を操作ログに記録する

起動:  python server/app.py            （このPCからだけ使う）
       python server/app.py --host 0.0.0.0   （社内ネットワークの他のPCからも使う）
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import math
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

from flask import (Flask, Response, abort, g, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DATA_DIR = Path(os.environ.get("FLOWMAP_DATA", HERE / "data"))
DASHBOARD = Path(os.environ.get("FLOWMAP_DASHBOARD", ROOT / "出力" / "物流フローマップ.html"))
DB_PATH = DATA_DIR / "app.db"
STATE_PATH = DATA_DIR / "current.json"      # サーバーに保存された最新のデータ
HISTORY_DIR = DATA_DIR / "history"          # 保存のたびに残す、それ以前のデータ

ROLES = {"admin": "管理者", "editor": "編集者", "viewer": "閲覧者"}
CAN_EDIT = {"admin", "editor"}
MIN_PASSWORD = 8
MAX_FAILURES = 5                 # この回数続けて失敗すると、しばらくログインできない
LOCK_SECONDS = 300
PAYLOAD_OPEN = '<script id="payload" type="application/json">'

app = Flask(__name__)
app.config.update(
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_NAME="flowmap_session",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)


# ---------- 保存先 ----------
def init_storage() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    HISTORY_DIR.mkdir(exist_ok=True)
    key_path = DATA_DIR / "secret_key"
    if not key_path.exists():
        key_path.write_text(secrets.token_hex(32), encoding="utf-8")
        key_path.chmod(0o600)
    app.secret_key = key_path.read_text(encoding="utf-8").strip()
    with sqlite3.connect(DB_PATH) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at TEXT NOT NULL,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                summary TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT ''
            );
        """)


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def write_log(action: str, summary: str, detail=None, username: str | None = None) -> None:
    """操作ログへ一件書く。detail は変更内容などの明細（JSON）。"""

    name = username or (g.user["username"] if g.get("user") else "-")
    text = json.dumps(detail, ensure_ascii=False) if detail is not None else ""
    db = get_db()
    db.execute("INSERT INTO audit_log (at, username, action, summary, detail) VALUES (?, ?, ?, ?, ?)",
               (now_text(), name, action, summary, text))
    db.commit()


# ---------- ログイン ----------
_failures: dict[str, list[float]] = {}


def locked(key: str) -> bool:
    recent = [t for t in _failures.get(key, []) if time.time() - t < LOCK_SECONDS]
    _failures[key] = recent
    return len(recent) >= MAX_FAILURES


def note_failure(key: str) -> None:
    _failures.setdefault(key, []).append(time.time())


def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals["ROLES"] = ROLES


@app.before_request
def load_user_and_check_csrf() -> None:
    g.user = None
    user_id = session.get("user_id")
    if user_id is not None:
        row = get_db().execute("SELECT * FROM users WHERE id = ? AND active = 1", (user_id,)).fetchone()
        if row is None:
            session.clear()      # 無効にされたアカウントは、その場で使えなくなる
        else:
            g.user = row
    if request.method == "POST":
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, "画面を開き直してから、もう一度操作してください。")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if request.path.startswith("/api/"):
                return jsonify(ok=False, message="ログインの有効期限が切れました。ページを開き直してログインしてください。"), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def user_count() -> int:
    return get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0]


def password_problem(password: str, confirm: str | None = None) -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"パスワードは{MIN_PASSWORD}文字以上にしてください。"
    if confirm is not None and password != confirm:
        return "確認用のパスワードが一致しません。"
    return None


def username_problem(username: str) -> str | None:
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{3,32}", username):
        return "ユーザー名は半角英数字と . _ - の3～32文字にしてください。"
    return None


@app.route("/setup", methods=["GET", "POST"])
def setup():
    """最初の管理者を作る。アカウントが一つもないときに、サーバーを動かしているPCからだけ開ける。"""

    if user_count() > 0:
        return redirect(url_for("login"))
    if request.remote_addr not in ("127.0.0.1", "::1"):
        abort(403, "最初の管理者は、サーバーを動かしているPCのブラウザで作成してください。")
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        error = username_problem(username) or password_problem(password, request.form.get("confirm", ""))
        if error is None:
            db = get_db()
            db.execute("INSERT INTO users (username, password_hash, role, created_at, created_by) VALUES (?, ?, 'admin', ?, ?)",
                       (username, generate_password_hash(password), now_text(), "初期設定"))
            db.commit()
            write_log("アカウント作成", f"最初の管理者「{username}」を作成", username=username)
            return redirect(url_for("login"))
    return render_template("setup.html", error=error, min_password=MIN_PASSWORD)


@app.route("/login", methods=["GET", "POST"])
def login():
    if user_count() == 0:
        return redirect(url_for("setup"))
    if g.user is not None:
        return redirect(url_for("dashboard"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        key = username.lower()
        if locked(key):
            error = "ログインに続けて失敗したため、しばらく利用できません。数分後にもう一度お試しください。"
        else:
            row = get_db().execute("SELECT * FROM users WHERE username = ? AND active = 1", (username,)).fetchone()
            if row is not None and check_password_hash(row["password_hash"], request.form.get("password", "")):
                _failures.pop(key, None)
                session.clear()
                session.permanent = True
                session["user_id"] = row["id"]
                csrf_token()
                write_log("ログイン", "ログインしました", username=row["username"])
                return redirect(url_for("dashboard"))
            note_failure(key)
            write_log("ログイン失敗", "ユーザー名またはパスワードが違います", username=username[:32] or "-")
            error = "ユーザー名またはパスワードが違います。"
    csrf_token()
    return render_template("login.html", error=error)


@app.post("/logout")
@login_required
def logout():
    write_log("ログアウト", "ログアウトしました")
    session.clear()
    return redirect(url_for("login"))


@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    message = error = None
    if request.method == "POST":
        if not check_password_hash(g.user["password_hash"], request.form.get("current", "")):
            error = "現在のパスワードが違います。"
        else:
            error = password_problem(request.form.get("password", ""), request.form.get("confirm", ""))
        if error is None:
            db = get_db()
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (generate_password_hash(request.form["password"]), g.user["id"]))
            db.commit()
            write_log("パスワード変更", "自分のパスワードを変更")
            message = "パスワードを変更しました。"
    return render_template("account.html", message=message, error=error, min_password=MIN_PASSWORD)


# ---------- アカウント管理 ----------
@app.get("/admin")
@admin_required
def admin():
    users = get_db().execute("SELECT * FROM users ORDER BY id").fetchall()
    return render_template("admin.html", users=users, message=request.args.get("message"),
                           error=request.args.get("error"), min_password=MIN_PASSWORD)


@app.post("/admin/users")
@admin_required
def add_user():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "")
    error = username_problem(username) or password_problem(password)
    if error is None and role not in ROLES:
        error = "役割を選んでください。"
    if error is None and get_db().execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        error = f"ユーザー名「{username}」はすでに使われています。"
    if error:
        return redirect(url_for("admin", error=error))
    db = get_db()
    db.execute("INSERT INTO users (username, password_hash, role, created_at, created_by) VALUES (?, ?, ?, ?, ?)",
               (username, generate_password_hash(password), role, now_text(), g.user["username"]))
    db.commit()
    write_log("アカウント作成", f"「{username}」を{ROLES[role]}として作成")
    return redirect(url_for("admin", message=f"アカウント「{username}」を作成しました。"))


@app.post("/admin/users/<int:user_id>")
@admin_required
def update_user(user_id: int):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    role = request.form.get("role", target["role"])
    active = 1 if request.form.get("active") == "1" else 0
    password = request.form.get("password", "")
    if role not in ROLES:
        return redirect(url_for("admin", error="役割を選んでください。"))
    # 有効な管理者が一人もいなくなる変更は受け付けない
    still_admin = role == "admin" and active == 1
    others = db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1 AND id != ?", (user_id,)).fetchone()[0]
    if not still_admin and others == 0:
        return redirect(url_for("admin", error="有効な管理者が一人もいなくなるため、変更できません。"))
    if password:
        problem = password_problem(password)
        if problem:
            return redirect(url_for("admin", error=problem))
    changes = []
    if role != target["role"]:
        changes.append(f"役割 {ROLES[target['role']]} → {ROLES[role]}")
    if active != target["active"]:
        changes.append("有効にした" if active else "無効にした")
    if password:
        changes.append("パスワードを再設定")
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(password), user_id))
    if not changes:
        return redirect(url_for("admin", message="変更はありません。"))
    db.execute("UPDATE users SET role = ?, active = ? WHERE id = ?", (role, active, user_id))
    db.commit()
    write_log("アカウント変更", f"「{target['username']}」: " + "、".join(changes))
    return redirect(url_for("admin", message=f"アカウント「{target['username']}」を変更しました。"))


# ---------- 操作ログ ----------
def query_log(args):
    where, params = [], []
    if args.get("user"):
        where.append("username = ?")
        params.append(args["user"])
    if args.get("action"):
        where.append("action = ?")
        params.append(args["action"])
    if args.get("q"):
        where.append("(summary LIKE ? OR detail LIKE ?)")
        params += [f"%{args['q']}%"] * 2
    sql = "SELECT * FROM audit_log" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC"
    return sql, params


def change_lines(detail_text: str) -> list[str]:
    """ログの明細（JSON）を、人が読める行に直す。"""

    if not detail_text:
        return []
    try:
        detail = json.loads(detail_text)
    except ValueError:
        return [detail_text]
    lines = []
    if isinstance(detail, dict):
        if detail.get("comment"):
            lines.append(f"変更理由: {detail['comment']}")
        for change in detail.get("changes", []):
            head = f"[{change['kind']}] {change['key']} を{change['type']}"
            fields = change.get("fields") or {}
            if fields:
                head += ": " + " / ".join(f"{name} {show(old)} → {show(new)}" for name, (old, new) in fields.items())
            lines.append(head)
    return lines


def show(value) -> str:
    if value is None or value == "":
        return "（空欄）"
    if isinstance(value, list):
        return "[" + "、".join(show(v) for v in value) + "]"
    return str(value)


@app.get("/admin/log")
@admin_required
def audit_log():
    page = max(1, request.args.get("page", 1, type=int))
    size = 50
    sql, params = query_log(request.args)
    db = get_db()
    rows = db.execute(sql + " LIMIT ? OFFSET ?", (*params, size + 1, (page - 1) * size)).fetchall()
    entries = [{**dict(row), "lines": change_lines(row["detail"])} for row in rows[:size]]
    return render_template(
        "log.html", entries=entries, page=page, has_next=len(rows) > size, args=request.args,
        users=[r[0] for r in db.execute("SELECT DISTINCT username FROM audit_log ORDER BY username")],
        actions=[r[0] for r in db.execute("SELECT DISTINCT action FROM audit_log ORDER BY action")],
    )


@app.get("/admin/log.csv")
@admin_required
def audit_log_csv():
    sql, params = query_log(request.args)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["日時", "ユーザー", "操作", "概要", "明細"])
    for row in get_db().execute(sql, params):
        writer.writerow([row["at"], row["username"], row["action"], row["summary"], "\n".join(change_lines(row["detail"]))])
    return Response("﻿" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=operation_log.csv"})


# ---------- ダッシュボードとデータ ----------
def read_dashboard() -> tuple[str, dict, int, int]:
    """ノートブックが作ったHTMLを読み、(HTML, 埋め込みデータ, データの開始位置, 終了位置) を返す。"""

    if not DASHBOARD.exists():
        abort(503, f"ダッシュボードがまだ作られていません。ノートブックを実行して {DASHBOARD.name} を作成してください。")
    page = DASHBOARD.read_text(encoding="utf-8")
    start = page.index(PAYLOAD_OPEN) + len(PAYLOAD_OPEN)
    end = page.index("</script>", start)
    return page, json.loads(page[start:end]), start, end


def current_payload(base: dict) -> dict:
    """表示するデータを返す。サーバーに保存された変更があればそれを、なければノートブックの出力を使う。"""

    if STATE_PATH.exists():
        state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        if state.get("base_generated") == base.get("generated"):
            return state["payload"]
        # ノートブックでHTMLを作り直した: サーバー上の変更は履歴へ移し、新しい出力を使う
        archived = HISTORY_DIR / f"{datetime.now():%Y%m%d-%H%M%S}_before-regenerate.json"
        STATE_PATH.replace(archived)
        write_log("データ再生成", f"ノートブックの出力が更新されたため、サーバー上の変更を履歴へ移しました（{archived.name}）",
                  username="システム")
    return base


def as_json_script(value) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False).replace("<", "\\u003c")


@app.get("/")
@login_required
def dashboard():
    page, base, start, end = read_dashboard()
    payload = current_payload(base)
    context = {
        "user": g.user["username"], "role": g.user["role"], "roleLabel": ROLES[g.user["role"]],
        "canEdit": g.user["role"] in CAN_EDIT, "isAdmin": g.user["role"] == "admin", "csrf": csrf_token(),
    }
    page = page[:start] + as_json_script(payload) + page[end:]
    inject = f'<script id="server-context">window.FLOWMAP_SERVER = {as_json_script(context)};</script>'
    page = page.replace("</head>", inject + "\n</head>", 1)
    return Response(page, mimetype="text/html", headers={"Cache-Control": "no-store"})


# 変更内容の比較に使う項目名
SITE_FIELDS = {"lat": "緯度", "lon": "経度", "region": "地域"}
TRIP_FIELDS = {"name": "便名称", "cls": "車格", "mode": "輸送手段", "count": "便数", "drivers": "人数", "vehicles": "車数",
               "planned": "積載率計画", "actual": "積載率実績", "day": "料金昼", "night": "料金夜"}
ROUTE_FIELDS = {"fc": "From_会社名称", "fa": "From_工区", "fp": "From_出荷場", "tc": "To_会社名称", "ta": "To_工区",
                "tp": "To_受入場", "volume": "荷量", "vias": "中継", "codes": "便コード"}


def norm(value):
    """比較用に値をそろえる。空欄の表し方や、数値と文字列の違いを無視する。"""

    if isinstance(value, list):
        items = [norm(v) for v in value]
        while items and items[-1] is None:
            items.pop()
        return items
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return round(float(value), 6)
    text = str(value).strip()
    if text == "":
        return None
    try:
        return round(float(text), 6)
    except ValueError:
        return text


def edit_state(payload: dict) -> dict:
    """比較する形（拠点・輸送ルート・便の行）を取り出す。編集前のデータからも同じ形を作る。"""

    state = payload.get("editState")
    if state:
        return state
    trips = payload.get("trips", {})
    return {
        "sites": [{"site": s["site"], "lat": s["lat"], "lon": s["lon"], "region": s.get("region")} for s in payload.get("sites", [])],
        "routes": [{"mno": s["mNo"], "split": s["split"], "fc": s["fc"], "fa": s["fa"], "fp": s["fp"], "tc": s["tc"],
                    "ta": s["ta"], "tp": s["tp"], "volume": s["volume"], "vias": s["nodes"][1:-1], "codes": s["codes"]}
                   for s in payload.get("shipments", [])],
        "trips": [{"code": code, **trips[code]} for code in payload.get("tripOrder", list(trips))],
    }


def diff_rows(kind: str, old_rows, new_rows, key, fields: dict) -> list[dict]:
    old = {key(r): r for r in old_rows if key(r)}
    new = {key(r): r for r in new_rows if key(r)}
    changes = []
    for k in old.keys() - new.keys():
        changes.append({"kind": kind, "key": k, "type": "削除"})
    for k in new.keys() - old.keys():
        filled = {label: [None, new[k].get(f)] for f, label in fields.items() if norm(new[k].get(f)) not in (None, [])}
        changes.append({"kind": kind, "key": k, "type": "追加", "fields": filled})
    for k in old.keys() & new.keys():
        changed = {label: [old[k].get(f), new[k].get(f)] for f, label in fields.items()
                   if norm(old[k].get(f)) != norm(new[k].get(f))}
        if changed:
            changes.append({"kind": kind, "key": k, "type": "変更", "fields": changed})
    return sorted(changes, key=lambda c: (c["type"], str(c["key"])))


def diff_payloads(old: dict, new: dict) -> list[dict]:
    """保存前後のデータを比べ、変更内容の一覧を返す。"""

    a, b = edit_state(old), edit_state(new)
    text = lambda v: "" if norm(v) is None else str(v).strip()
    route_key = lambda r: f"M-NO {text(r.get('mno'))} / 分割NO {text(r.get('split'))}" if text(r.get("mno")) else ""
    changes = diff_rows("拠点", a["sites"], b["sites"], lambda r: text(r.get("site")), SITE_FIELDS)
    changes += diff_rows("便情報", a["trips"], b["trips"], lambda r: text(r.get("code")), TRIP_FIELDS)
    changes += diff_rows("輸送ルート", a["routes"], b["routes"], route_key, ROUTE_FIELDS)
    via = lambda payload: [{"key": f"{r['from']} → {r['to']}", "via": r.get("via") or []}
                           for r in payload.get("roads", []) if r.get("mode", "トラック") == "トラック"]
    changes += [c for c in diff_rows("道路ルート", via(old), via(new), lambda r: r["key"], {"via": "経由地"}) if c["type"] == "変更"]
    return changes


@app.post("/api/save")
@login_required
def save_data():
    """編集したデータをサーバーへ保存する。本人のパスワードが要る。変更内容は操作ログに残す。"""

    if g.user["role"] not in CAN_EDIT:
        return jsonify(ok=False, message="このアカウントは閲覧専用のため、保存できません。"), 403
    body = request.get_json(silent=True) or {}
    key = "save:" + g.user["username"].lower()
    if locked(key):
        return jsonify(ok=False, message="パスワードの入力に続けて失敗したため、しばらく保存できません。数分後にもう一度お試しください。"), 429
    if not check_password_hash(g.user["password_hash"], str(body.get("password", ""))):
        note_failure(key)
        write_log("保存失敗", "データ保存時のパスワードが違います")
        return jsonify(ok=False, message="パスワードが違います。"), 403
    _failures.pop(key, None)

    payload = body.get("payload")
    required = ("sites", "shipments", "legs", "trips", "editState")
    if not isinstance(payload, dict) or any(name not in payload for name in required):
        return jsonify(ok=False, message="送られたデータの形式が正しくありません。ページを開き直してください。"), 400
    _page, base, _start, _end = read_dashboard()
    previous = current_payload(base)
    changes = diff_payloads(previous, payload)
    if not changes:
        return jsonify(ok=False, message="変更はありません。"), 200

    stamp = datetime.now()
    payload["generated"] = f"{stamp:%Y-%m-%d %H:%M:%S}（{g.user['username']} が変更）"
    if STATE_PATH.exists():
        STATE_PATH.replace(HISTORY_DIR / f"{stamp:%Y%m%d-%H%M%S}_{g.user['username']}.json")
    else:
        (HISTORY_DIR / f"{stamp:%Y%m%d-%H%M%S}_original.json").write_text(
            json.dumps({"base_generated": base.get("generated"), "payload": base}, ensure_ascii=False), encoding="utf-8")
    temp = STATE_PATH.with_suffix(".tmp")
    temp.write_text(json.dumps({"base_generated": base.get("generated"), "payload": payload}, ensure_ascii=False), encoding="utf-8")
    temp.replace(STATE_PATH)

    counts: dict[str, int] = {}
    for change in changes:
        counts[change["kind"]] = counts.get(change["kind"], 0) + 1
    summary = "データを変更: " + "、".join(f"{kind} {n}件" for kind, n in counts.items())
    comment = str(body.get("comment", "")).strip()[:500]
    write_log("データ変更", summary, {"comment": comment, "changes": changes})
    return jsonify(ok=True, message=summary, generated=payload["generated"], count=len(changes))


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(503)
def show_error(error):
    if request.path.startswith("/api/"):
        return jsonify(ok=False, message=error.description), error.code
    return render_template("error.html", code=error.code, message=error.description), error.code


init_storage()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="工場間物流フローマップのサーバー")
    parser.add_argument("--host", default="127.0.0.1", help="0.0.0.0 にすると社内ネットワークの他のPCからも開ける")
    parser.add_argument("--port", type=int, default=8000)
    options = parser.parse_args()
    print(f"ブラウザで http://{'localhost' if options.host == '127.0.0.1' else options.host}:{options.port} を開いてください。")
    try:
        from waitress import serve
        serve(app, host=options.host, port=options.port)
    except ImportError:
        app.run(host=options.host, port=options.port)
