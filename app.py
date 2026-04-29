from flask import Flask, request, jsonify, render_template
from db import get_db_connection
import bcrypt
import pyotp
import qrcode
import jwt
import datetime
from functools import wraps
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'mysecretkey123'


# ================= JWT =================
def generate_token(user):
    return jwt.encode({
        "id": user["id"],
        "email": user["email"],
        "role": user["role"],
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=2)
    }, app.config['SECRET_KEY'], algorithm="HS256")


# ================= TOKEN MIDDLEWARE =================
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):

        token = request.headers.get('Authorization')

        if not token:
            return jsonify({"error": "Token is missing"}), 401

        try:
            decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            request.user = decoded

        except:
            return jsonify({"error": "Invalid token"}), 401

        return f(*args, **kwargs)

    return decorated


# ================= ROLE CHECK =================
def role_required(role):
    def wrapper(f):
        @wraps(f)
        def decorated(*args, **kwargs):

            if request.user["role"] != role:
                return jsonify({"error": "Access denied"}), 403

            return f(*args, **kwargs)

        return decorated
    return wrapper


# ================= HOME =================
@app.route('/')
def home():
    return render_template("index.html")


# ================= REGISTER =================
@app.route('/register', methods=['POST'])
def register():
    data = request.json

    name = data.get('name')
    email = data.get('email')
    password = data.get('password')
    role = data.get('role')

    if not all([name, email, password, role]):
        return jsonify({"error": "Missing fields"}), 400

    hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    secret = pyotp.random_base32()

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            INSERT INTO users (name, email, password, role, twofa_secret)
            VALUES (%s, %s, %s, %s, %s)
        """, (name, email, hashed_password, role, secret))

        conn.commit()

        return jsonify({
            "message": "User registered successfully 🚀"
        })

    finally:
        cursor.close()
        conn.close()


# ================= LOGIN =================
@app.route('/login', methods=['POST'])
def login():
    data = request.json

    email = data.get('email')
    password = data.get('password')
    role = data.get('role')  # 👈 الجديد

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()

        if not user:
            return jsonify({"error": "User not found"}), 404

        #  تحقق من الباسورد
        if not bcrypt.checkpw(password.encode('utf-8'), user['password'].encode('utf-8')):
            return jsonify({"error": "Wrong password ❌"}), 401

        #  تحقق من الرول
        if user['role'] != role:
            return jsonify({"error": "Wrong role ❌"}), 403

        return jsonify({
            "message": "Login successful ✅",
            "email": email,
            "role": user["role"],
            "2fa_required": True
        })

    finally:
        cursor.close()
        conn.close()


# ================= QR =================
@app.route('/generate-qr/<email>')
def generate_qr(email):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("SELECT twofa_secret FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()

        if not user:
            return jsonify({"error": "User not found"}), 404

        otp_uri = pyotp.TOTP(user['twofa_secret']).provisioning_uri(
            name=email,
            issuer_name="AuthSystem"
        )

        img = qrcode.make(otp_uri)

        os.makedirs("static", exist_ok=True)
        file_path = f"static/{email}_qr.png"

        img.save(file_path)

        return jsonify({
            "message": "QR Generated successfully",
            "file": file_path
        })

    finally:
        cursor.close()
        conn.close()


# ================= VERIFY 2FA =================
@app.route('/verify-2fa', methods=['POST'])
def verify_2fa():

    data = request.json
    email = data.get('email')
    token = data.get('token')

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cursor.fetchone()

        if not user:
            return jsonify({"error": "User not found"}), 404

        totp = pyotp.TOTP(user['twofa_secret'])

        if totp.verify(token, valid_window=1):

            jwt_token = generate_token(user)

            return jsonify({
                "message": "2FA Verified ✅",
                "token": jwt_token,
                "role": user["role"]
            })

        return jsonify({"error": "Invalid 2FA code ❌"}), 401

    finally:
        cursor.close()
        conn.close()


# ================= FRONTEND PAGES =================
@app.route('/register-page')
def register_page():
    return render_template("register.html")

@app.route('/login-page')
def login_page():
    return render_template("login.html")

@app.route('/2fa')
def twofa_page():
    return render_template("2fa.html")

@app.route('/qr')
def qr_page():
    return render_template("qr.html")



# ================= DASHBOARD PAGES =================

@app.route('/admin-page')
def admin_page():
    return render_template("dashboard/admin.html")


@app.route('/manager-page')
def manager_page():
    return render_template("dashboard/manager.html")


@app.route('/user-page')
def user_page():
    return render_template("dashboard/user.html")


# ================= RUN =================
if __name__ == '__main__':
    app.run(debug=True)