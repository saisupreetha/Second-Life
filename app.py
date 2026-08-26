import os
import sqlite3
from datetime import datetime
from flask import Flask, Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-this-secret")
app.config["UPLOAD_FOLDER"] = os.environ.get("UPLOAD_FOLDER", os.path.join(app.root_path, "static", "uploads"))
DATABASE = os.environ.get("DATABASE_PATH", os.path.join(app.root_path, "database.db"))
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif"}
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

SCHEMA = """
CREATE TABLE IF NOT EXISTS user (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS item (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, name TEXT NOT NULL, condition TEXT, age TEXT, usage TEXT, description TEXT NOT NULL, image_filename TEXT NOT NULL, posted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (owner_id) REFERENCES user(id));
CREATE TABLE IF NOT EXISTS message (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER NOT NULL, sender_id INTEGER NOT NULL, receiver_id INTEGER NOT NULL, message_text TEXT NOT NULL, sent_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (item_id) REFERENCES item(id) ON DELETE CASCADE, FOREIGN KEY (sender_id) REFERENCES user(id), FOREIGN KEY (receiver_id) REFERENCES user(id));
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    connection = g.pop("db", None)
    if connection:
        connection.close()


def migrate_db():
    connection = db()
    user_columns = {row["name"] for row in connection.execute("PRAGMA table_info(user)")}
    if "password_hash" not in user_columns:
        connection.execute("ALTER TABLE user ADD COLUMN password_hash TEXT")
        if "password" in user_columns:
            old_users = connection.execute("SELECT id, password FROM user WHERE password_hash IS NULL").fetchall()
            for old_user in old_users:
                connection.execute("UPDATE user SET password_hash = ? WHERE id = ?", (generate_password_hash(old_user["password"]), old_user["id"]))

    item_columns = {row["name"] for row in connection.execute("PRAGMA table_info(item)")}
    if "image_filename" not in item_columns:
        connection.execute("ALTER TABLE item ADD COLUMN image_filename TEXT")
        if "image_url" in item_columns:
            connection.execute("UPDATE item SET image_filename = image_url WHERE image_filename IS NULL")
    connection.commit()


with app.app_context():
    db().executescript(SCHEMA)
    db().commit()
    migrate_db()


def user():
    user_id = session.get("user_id")
    return db().execute("SELECT * FROM user WHERE id = ?", (user_id,)).fetchone() if user_id else None


def valid_image(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def item_query(where="", args=()):
    row = db().execute("SELECT item.*, user.username AS posted_by FROM item JOIN user ON user.id = item.owner_id " + where, args).fetchone()
    return dict(row) if row else None


def item_list():
    rows = db().execute("SELECT item.*, user.username AS posted_by FROM item JOIN user ON user.id = item.owner_id ORDER BY item.posted_at DESC").fetchall()
    return [dict(row) for row in rows]


def message_dict(row):
    result = dict(row)
    if isinstance(result.get("sent_at"), str):
        result["sent_at"] = datetime.fromisoformat(result["sent_at"])
    return result


auth_bp = Blueprint("auth", __name__, url_prefix="/auth")
main_bp = Blueprint("main", __name__)
messages_bp = Blueprint("messages", __name__, url_prefix="/messages")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        account = db().execute("SELECT * FROM user WHERE username = ?", (username,)).fetchone()
        if not account or not check_password_hash(account["password_hash"], request.form.get("password", "")):
            flash("Invalid username or password.", "danger")
            return render_template("login.html")
        session["user_id"] = account["id"]
        session["username"] = account["username"]
        flash("Logged in successfully.", "success")
        return redirect(url_for("main.index"))
    return render_template("login.html")


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("main.index"))


@main_bp.route("/")
def index():
    return render_template("index.html")


@main_bp.route("/browse_items")
def browse_items():
    return render_template("browse_items.html", items=item_list())


@main_bp.route("/post_item", methods=["GET", "POST"])
def post_item():
    account = user()
    if not account:
        flash("Please log in before posting an item.", "danger")
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        name, description = request.form.get("name", "").strip(), request.form.get("description", "").strip()
        image = request.files.get("image_file")
        if not name or not description or not image or not valid_image(image.filename):
            flash("Name, description, and a valid image file are required.", "danger")
            return render_template("post_item.html")
        filename = secure_filename(image.filename)
        image.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
        db().execute("INSERT INTO item (owner_id,name,description,condition,age,usage,image_filename) VALUES (?,?,?,?,?,?,?)", (account["id"], name, description, request.form.get("condition"), request.form.get("age"), request.form.get("usage"), filename))
        db().commit()
        flash("Item posted successfully.", "success")
        return redirect(url_for("main.browse_items"))
    return render_template("post_item.html")


@main_bp.route("/item_detail/<int:item_id>")
def item_detail(item_id):
    item = item_query("WHERE item.id = ?", (item_id,))
    if not item:
        flash("Item not found.", "danger")
        return redirect(url_for("main.browse_items"))
    return render_template("item_detail.html", item=item)


@main_bp.route("/edit_item/<int:item_id>", methods=["GET", "POST"])
def edit_item(item_id):
    item = item_query("WHERE item.id = ?", (item_id,))
    account = user()
    if not item:
        flash("Item not found.", "danger")
        return redirect(url_for("main.browse_items"))
    if not account or account["username"] != item["posted_by"]:
        flash("You are not authorized to edit this item.", "danger")
        return redirect(url_for("main.item_detail", item_id=item_id))
    if request.method == "POST":
        name, description = request.form.get("name", "").strip(), request.form.get("description", "").strip()
        if not name or not description:
            flash("Name and description are required.", "danger")
            return render_template("edit_item.html", item=item)
        db().execute("UPDATE item SET name=?,description=?,condition=?,age=?,usage=? WHERE id=?", (name, description, request.form.get("condition"), request.form.get("age"), request.form.get("usage"), item_id))
        image = request.files.get("image_file")
        if image and image.filename and valid_image(image.filename):
            filename = secure_filename(image.filename)
            image.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
            db().execute("UPDATE item SET image_filename=? WHERE id=?", (filename, item_id))
        db().commit()
        flash("Item updated successfully.", "success")
        return redirect(url_for("main.item_detail", item_id=item_id))
    return render_template("edit_item.html", item=item)


@main_bp.route("/delete_item/<int:item_id>", methods=["POST"])
def delete_item(item_id):
    item, account = item_query("WHERE item.id = ?", (item_id,)), user()
    if not item:
        flash("Item not found.", "danger")
    elif not account or account["username"] != item["posted_by"]:
        flash("You are not authorized to delete this item.", "danger")
    else:
        db().execute("DELETE FROM item WHERE id=?", (item_id,))
        db().commit()
        flash("Item deleted successfully.", "success")
    return redirect(url_for("main.browse_items"))


@main_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username, password = request.form.get("username", "").strip(), request.form.get("password", "")
        if not username or not password:
            flash("Username and password are required.", "danger")
        elif password != request.form.get("confirm_password", ""):
            flash("Passwords do not match.", "danger")
        else:
            try:
                user_columns = {row["name"] for row in db().execute("PRAGMA table_info(user)")}
                if "password" in user_columns:
                    db().execute("INSERT INTO user (username,password,password_hash) VALUES (?,?,?)", (username, "", generate_password_hash(password)))
                else:
                    db().execute("INSERT INTO user (username,password_hash) VALUES (?,?)", (username, generate_password_hash(password)))
                db().commit()
                flash("Registration successful. Please log in.", "success")
                return redirect(url_for("auth.login"))
            except sqlite3.IntegrityError:
                flash("That username is already registered.", "danger")
    return render_template("register.html")


@main_bp.route("/reply", methods=["GET", "POST"])
def reply():
    account = user()
    if not account:
        flash("Please log in to send messages.", "danger")
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        recipient, text = request.form.get("recipient", "").strip(), request.form.get("message", "").strip()
        item_id = request.form.get("item_id", type=int)
        recipient_user = db().execute("SELECT * FROM user WHERE username=?", (recipient,)).fetchone()
        item = item_query("WHERE item.id=?", (item_id,)) if item_id is not None else None
        if not recipient_user or not text or not item:
            flash("A valid recipient, message, and item are required.", "danger")
            return redirect(request.referrer or url_for("main.index"))
        db().execute("INSERT INTO message (item_id,sender_id,receiver_id,message_text) VALUES (?,?,?,?)", (item_id, account["id"], recipient_user["id"], text))
        db().commit()
        flash("Message sent successfully.", "success")
        return redirect(url_for("main.index"))
    message_id = request.args.get("message_id", type=int)
    row = db().execute("SELECT message.*,item.name AS item_name,sender.username AS sender_username FROM message JOIN item ON item.id=message.item_id JOIN user AS sender ON sender.id=message.sender_id WHERE message.id=?", (message_id,)).fetchone() if message_id is not None else None
    if not row:
        flash("Original message not found.", "danger")
        return redirect(url_for("main.index"))
    return render_template("reply.html", original_message=message_dict(row))


@messages_bp.route("/inbox")
def inbox():
    account = user()
    if not account:
        flash("Please log in to view your inbox.", "danger")
        return redirect(url_for("auth.login"))
    rows = db().execute("SELECT message.*,item.name AS item_name,sender.username AS sender_username,receiver.username AS recipient FROM message JOIN item ON item.id=message.item_id JOIN user AS sender ON sender.id=message.sender_id JOIN user AS receiver ON receiver.id=message.receiver_id WHERE message.receiver_id=? ORDER BY message.sent_at DESC", (account["id"],)).fetchall()
    return render_template("inbox.html", messages=[message_dict(row) for row in rows])


app.register_blueprint(auth_bp)
app.register_blueprint(main_bp)
app.register_blueprint(messages_bp)

if __name__ == "__main__":
    app.run(debug=True)
