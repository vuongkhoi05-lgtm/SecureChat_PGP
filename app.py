
import os
import json
import sqlite3
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
)

from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidKey
from werkzeug.security import generate_password_hash, check_password_hash

from src.rsa_handler import (
    generate_rsa_keys,
    export_private_key,
    export_public_key,
)

from src.pgp_handler import encrypt_sign, decrypt_verify


# ============================================================
# 1. CẤU HÌNH ỨNG DỤNG
# ============================================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "securechat-pgp-development-key-change-me",
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_DIR = os.path.join(BASE_DIR, "database")
DATABASE = os.path.join(DATABASE_DIR, "chat.db")

# Lưu khóa riêng đã mở trong RAM.
# Khi Flask khởi động lại, người dùng phải đăng nhập lại.
active_private_keys = {}


# ============================================================
# 2. KẾT NỐI DATABASE
# ============================================================

def get_db():
    os.makedirs(DATABASE_DIR, exist_ok=True)

    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


# ============================================================
# 3. KHỞI TẠO DATABASE
# ============================================================

def init_db():

    with get_db() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                public_key BLOB NOT NULL,
                private_key BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                encrypted_data TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY(sender_id)
                    REFERENCES users(id),

                FOREIGN KEY(receiver_id)
                    REFERENCES users(id)
            )
        """)


# ============================================================
# 4. HÀM HỖ TRỢ
# ============================================================

def load_public_key(pem_data):

    if not pem_data:
        raise ValueError("Không tìm thấy khóa công khai.")

    return serialization.load_pem_public_key(
        bytes(pem_data)
    )


# ============================================================
# 5. BẢO VỆ ROUTE
# ============================================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        user_id = session.get("user_id")

        if user_id is None:
            flash("Vui lòng đăng nhập để tiếp tục.")
            return redirect(url_for("login"))

        if user_id not in active_private_keys:

            session.clear()

            flash(
                "Phiên đăng nhập đã hết hạn. "
                "Vui lòng đăng nhập lại."
            )

            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# ============================================================
# 6. TRANG CHỦ
# ============================================================

@app.route("/")
def index():

    if "user_id" not in session:
        return redirect(url_for("login"))

    return redirect(url_for("chat"))


# ============================================================
# 7. ĐĂNG KÝ
# ============================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password",
            request.form.get("password_confirm", "")
        )

        if len(username) < 3:

            flash(
                "Tên tài khoản phải có ít nhất 3 ký tự."
            )

            return redirect(url_for("register"))

        if len(password) < 8:

            flash(
                "Mật khẩu phải có ít nhất 8 ký tự."
            )

            return redirect(url_for("register"))

        if confirm_password and password != confirm_password:

            flash("Mật khẩu xác nhận không khớp.")

            return redirect(url_for("register"))

        try:

            # Tạo cặp khóa RSA-2048
            private_key, public_key = generate_rsa_keys()

            if private_key.key_size < 2048:

                raise ValueError(
                    "Khóa RSA phải có độ dài tối thiểu 2048 bit."
                )

            # Mã hóa khóa riêng bằng mật khẩu tài khoản
            private_pem = export_private_key(
                private_key,
                password.encode("utf-8")
            )

            # Xuất khóa công khai
            public_pem = export_public_key(public_key)

            # Băm mật khẩu đăng nhập
            password_hash = generate_password_hash(
                password,
                method="pbkdf2:sha256:600000"
            )

            # Lưu tài khoản vào database
            with get_db() as db:

                db.execute("""
                    INSERT INTO users
                    (
                        username,
                        password_hash,
                        public_key,
                        private_key
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    username,
                    password_hash,
                    public_pem,
                    private_pem
                ))

            flash(
                "Đăng ký thành công! Hãy đăng nhập."
            )

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            flash("Tên tài khoản đã tồn tại.")

        except Exception as error:

            app.logger.exception("REGISTER ERROR")

            flash(
                "Không thể tạo tài khoản: " + str(error)
            )

    return render_template("register.html")


# ============================================================
# 8. ĐĂNG NHẬP
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        with get_db() as db:

            user = db.execute(
                """
                SELECT *
                FROM users
                WHERE username = ?
                """,
                (username,)
            ).fetchone()

        if user and check_password_hash(
            user["password_hash"],
            password
        ):

            try:

                # Mở khóa riêng bằng mật khẩu
                private_key = serialization.load_pem_private_key(
                    bytes(user["private_key"]),
                    password=password.encode("utf-8")
                )

                if private_key.key_size < 2048:

                    raise ValueError(
                        "Khóa RSA không đủ 2048 bit."
                    )

                session.clear()

                session["user_id"] = user["id"]
                session["username"] = user["username"]

                # Lưu khóa riêng của tài khoản đang đăng nhập
                active_private_keys[user["id"]] = private_key

                return redirect(url_for("chat"))

            except (ValueError, TypeError, InvalidKey) as error:

                app.logger.warning(
                    "LOGIN KEY ERROR: %r",
                    error
                )

                flash(
                    "Không thể mở khóa riêng. "
                    "Vui lòng kiểm tra lại mật khẩu."
                )

        else:

            flash(
                "Tên tài khoản hoặc mật khẩu không đúng."
            )

    return render_template("login.html")


# ============================================================
# 9. ĐĂNG XUẤT
# ============================================================

@app.route("/logout")
@login_required
def logout():

    user_id = session.get("user_id")

    active_private_keys.pop(user_id, None)

    session.clear()

    flash("Bạn đã đăng xuất.")

    return redirect(url_for("login"))


# ============================================================
# 10. DANH SÁCH NGƯỜI DÙNG
# ============================================================

@app.route("/chat")
@login_required
def chat():

    user_id = session["user_id"]

    with get_db() as db:

        users = db.execute("""
            SELECT id, username
            FROM users
            WHERE id != ?
            ORDER BY username
        """, (user_id,)).fetchall()

    return render_template(
        "chat.html",
        users=users,
        username=session.get("username", "")
    )


# ============================================================
# 11. CUỘC TRÒ CHUYỆN
# ============================================================

@app.route(
    "/chat/<int:receiver_id>",
    methods=["GET", "POST"]
)
@login_required
def conversation(receiver_id):

    current_user_id = session["user_id"]

    current_private_key = active_private_keys[
        current_user_id
    ]

    # --------------------------------------------------------
    # LẤY THÔNG TIN TÀI KHOẢN
    # --------------------------------------------------------

    with get_db() as db:

        receiver = db.execute(
            """
            SELECT *
            FROM users
            WHERE id = ?
            """,
            (receiver_id,)
        ).fetchone()

        if receiver is None or receiver_id == current_user_id:

            flash("Người nhận không hợp lệ.")

            return redirect(url_for("chat"))

        sender = db.execute(
            """
            SELECT *
            FROM users
            WHERE id = ?
            """,
            (current_user_id,)
        ).fetchone()

        if sender is None:

            session.clear()

            flash("Không tìm thấy tài khoản.")

            return redirect(url_for("login"))

        # ----------------------------------------------------
        # GỬI TIN NHẮN
        # ----------------------------------------------------

        if request.method == "POST":

            message = request.form.get(
                "message", ""
            ).strip()

            if not message:

                flash("Tin nhắn không được để trống.")

                return redirect(
                    url_for(
                        "conversation",
                        receiver_id=receiver_id
                    )
                )

            if len(message) > 10000:

                flash("Tin nhắn quá dài.")

                return redirect(
                    url_for(
                        "conversation",
                        receiver_id=receiver_id
                    )
                )

            try:

                receiver_public_key = load_public_key(
                    receiver["public_key"]
                )

                sender_public_key = load_public_key(
                    sender["public_key"]
                )

                # Bản mã dành cho người nhận
                packet_for_receiver = encrypt_sign(
                    message,
                    current_private_key,
                    receiver_public_key
                )

                # Bản mã dành cho chính người gửi
                packet_for_sender = encrypt_sign(
                    message,
                    current_private_key,
                    sender_public_key
                )

                # Đóng gói hai bản mã
                encrypted_package = {
                    "for_receiver": packet_for_receiver,
                    "for_sender": packet_for_sender
                }

                # Lưu dữ liệu đã mã hóa
                db.execute("""
                    INSERT INTO messages
                    (
                        sender_id,
                        receiver_id,
                        encrypted_data
                    )
                    VALUES (?, ?, ?)
                """, (
                    current_user_id,
                    receiver_id,
                    json.dumps(encrypted_package)
                ))

                flash(
                    "Tin nhắn đã được mã hóa và gửi thành công."
                )

            except Exception:

                app.logger.exception(
                    "SEND MESSAGE ERROR"
                )

                flash(
                    "Không thể mã hóa hoặc gửi tin nhắn."
                )

            return redirect(
                url_for(
                    "conversation",
                    receiver_id=receiver_id
                )
            )

        # ----------------------------------------------------
        # LẤY LỊCH SỬ TRÒ CHUYỆN
        # ----------------------------------------------------

        rows = db.execute("""
            SELECT *
            FROM messages
            WHERE
                (sender_id = ? AND receiver_id = ?)
                OR
                (sender_id = ? AND receiver_id = ?)
            ORDER BY created_at ASC, id ASC
        """, (
            current_user_id,
            receiver_id,
            receiver_id,
            current_user_id
        )).fetchall()

        # Lấy khóa công khai của từng người gửi
        sender_public_keys = {}

        for row in rows:

            original_sender_id = row["sender_id"]

            if original_sender_id not in sender_public_keys:

                original_sender = db.execute(
                    """
                    SELECT public_key
                    FROM users
                    WHERE id = ?
                    """,
                    (original_sender_id,)
                ).fetchone()

                if original_sender is None:

                    sender_public_keys[
                        original_sender_id
                    ] = None

                else:

                    sender_public_keys[
                        original_sender_id
                    ] = load_public_key(
                        original_sender["public_key"]
                    )

    # --------------------------------------------------------
    # GIẢI MÃ VÀ XÁC MINH TIN NHẮN
    # --------------------------------------------------------

    messages = []

    for row in rows:

        try:

            stored_package = json.loads(
                row["encrypted_data"]
            )

            # Chọn bản mã dành cho người đang đăng nhập
            if "for_receiver" in stored_package:

                if row["sender_id"] == current_user_id:

                    packet = stored_package["for_sender"]

                else:

                    packet = stored_package["for_receiver"]

            else:

                # Hỗ trợ tin nhắn cũ chỉ có một packet
                packet = stored_package

            original_sender_public = sender_public_keys.get(
                row["sender_id"]
            )

            if original_sender_public is None:

                raise ValueError(
                    "Không tìm thấy khóa công khai người gửi."
                )

            # Giải mã và xác minh chữ ký
            result = decrypt_verify(
                packet,
                current_private_key,
                original_sender_public
            )

            messages.append({
                "sender_id": row["sender_id"],
                "created_at": row["created_at"],
                "text": result.get("message"),
                "status": result.get("status", "INVALID")
            })

        except Exception:

            app.logger.exception(
                "READ MESSAGE ERROR - message_id=%s",
                row["id"]
            )

            messages.append({
                "sender_id": row["sender_id"],
                "created_at": row["created_at"],
                "text": None,
                "status": "INVALID"
            })

    # --------------------------------------------------------
    # HIỂN THỊ GIAO DIỆN TRÒ CHUYỆN
    # --------------------------------------------------------

    return render_template(
        "conversation.html",
        receiver=receiver,
        messages_data=messages,
        current_user_id=current_user_id,
        username=session.get("username", "")
    )


# ============================================================
# 12. KHỞI CHẠY ỨNG DỤNG
# ============================================================

i# Khởi tạo database khi ứng dụng được nạp
init_db()

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
