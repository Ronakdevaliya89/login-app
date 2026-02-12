import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "secret123"


# ---------- DATABASE CONNECTION ----------
def get_db():
    con = sqlite3.connect("users.db", timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")  # prevents database lock
    return con


# ---------- CREATE TABLE (AUTO CREATE) ----------
with get_db() as con:
    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT
        )
    """)


# ---------- DEBUG: CHECK TABLE STRUCTURE ----------
def check_table():
    with get_db() as con:
        cur = con.execute("PRAGMA table_info(users)")
        columns = cur.fetchall()

        print("\n===== USERS TABLE STRUCTURE =====")
        for col in columns:
            print(col)
        print("=================================\n")


# ---------- LOGIN ----------
@app.route("/", methods=["GET", "POST"])
def login():
    msg = ""

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        with get_db() as con:
            cur = con.execute(
                "SELECT password FROM users WHERE username=?",
                (username,)
            )
            row = cur.fetchone()

        if row and check_password_hash(row["password"], password):
            session["user"] = username
            return redirect(url_for("home"))
        else:
            msg = "❌ Invalid username or password"

    return render_template("login.html", msg=msg)


# ---------- SIGNUP ----------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    msg = ""

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        with get_db() as con:
            cur = con.execute(
                "SELECT * FROM users WHERE username=?",
                (username,)
            )

            if cur.fetchone():
                msg = "❌ User already exists"
            else:
                hashed_password = generate_password_hash(password)

                con.execute(
                    "INSERT INTO users (username, password) VALUES (?, ?)",
                    (username, hashed_password)
                )

                print("New user added:", username)  # debug print

                session["user"] = username
                return redirect(url_for("home"))

    return render_template("signup.html", msg=msg)


# ---------- HOME ----------
@app.route("/home")
def home():
    if "user" not in session:
        return redirect(url_for("login"))

    return render_template("home.html", username=session["user"])


# ---------- LOGOUT ----------
@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


# ---------- ADMIN PANEL ----------
@app.route("/admin")
def admin():
    if "user" not in session:
        return redirect(url_for("login"))

    print("ADMIN PAGE OPENED")

    with get_db() as con:
        # debug: show table structure
        cur = con.execute("PRAGMA table_info(users)")
        print("TABLE STRUCTURE:", cur.fetchall())

        cur = con.execute("SELECT id, username FROM users")
        users = cur.fetchall()

    return render_template("admin.html", users=users)


# ---------- DELETE USER ----------
@app.route("/delete/<int:user_id>")
def delete_user(user_id):
    if "user" not in session:
        return redirect(url_for("login"))

    with get_db() as con:
        con.execute("DELETE FROM users WHERE id=?", (user_id,))
        print("User deleted:", user_id)

    return redirect(url_for("admin"))


# ---------- RUN ----------
if __name__ == "__main__":
    check_table()  # debug print
    app.run(debug=True)
