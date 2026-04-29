from flask import Flask, request, render_template, redirect, url_for, jsonify
from flask_sqlalchemy import SQLAlchemy
import bcrypt
import pyotp
import qrcode
import io
import base64
import jwt
import datetime

app = Flask(__name__)

# ---------------------------
# DB CONFIG
# ---------------------------
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

SECRET_KEY = "mysecretkey"

# ---------------------------
# USER MODEL
# ---------------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100))
    email = db.Column(db.String(100), unique=True)
    password = db.Column(db.LargeBinary)
    role = db.Column(db.String(20))
    secret = db.Column(db.String(100))
    twofa_enabled = db.Column(db.Boolean, default=False)

# ---------------------------
# CREATE DB
# ---------------------------
with app.app_context():
    db.create_all()

# ---------------------------
# HELPER TOKEN
# ---------------------------
def verify_token():
    token = request.headers.get("Authorization")

    if not token:
        return None, "No token provided"

    try:
        token = token.split(" ")[1]
        data = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return data, None
    except:
        return None, "Invalid token"

# =========================================================
# ===================== HTML ROUTES ========================
# =========================================================

@app.route("/")
def home():
    return render_template("register.html")

@app.route("/login-page")
def login_page():
    return render_template("login.html")

# ---------------------------
# REGISTER (HTML)
# ---------------------------
@app.route("/register", methods=["POST"])
def register():
    data = request.form

    if User.query.filter_by(email=data["email"]).first():
        return "Email already exists ❌"

    hashed_password = bcrypt.hashpw(
        data["password"].encode(), bcrypt.gensalt()
    )

    secret = pyotp.random_base32()

    user = User(
        name=data["name"],
        email=data["email"],
        password=hashed_password,
        role=data["role"],
        secret=secret
    )

    db.session.add(user)
    db.session.commit()

    return redirect(url_for("login_page"))

# ---------------------------
# LOGIN (HTML)
# ---------------------------
@app.route("/login", methods=["POST"])
def login():
    data = request.form

    user = User.query.filter_by(email=data["email"]).first()

    if not user:
        return "User not found ❌"

    if not bcrypt.checkpw(data["password"].encode(), user.password):
        return "Wrong password ❌"

    return redirect(url_for("qr", email=user.email))

# ---------------------------
# QR PAGE
# ---------------------------
@app.route("/qr")
def qr():
    email = request.args.get("email")
    user = User.query.filter_by(email=email).first()

    if not user:
        return "User not found ❌"

    otp = pyotp.TOTP(user.secret)
    uri = otp.provisioning_uri(name=user.email, issuer_name="SecureApp")

    img = qrcode.make(uri)

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    img_str = base64.b64encode(buffer.getvalue()).decode()

    return render_template("qr.html", img_str=img_str, email=user.email)

# ---------------------------
# VERIFY 2FA (HTML)
# ---------------------------
@app.route("/verify-2fa", methods=["POST"])
def verify_2fa():
    data = request.form

    user = User.query.filter_by(email=data["email"]).first()

    if not user:
        return "User not found ❌"

    totp = pyotp.TOTP(user.secret)

    if not totp.verify(data["code"]):
        return "Invalid OTP ❌"

    user.twofa_enabled = True
    db.session.commit()

    token = jwt.encode({
        "email": user.email,
        "role": user.role,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
    }, SECRET_KEY, algorithm="HS256")

    return render_template("dashboard.html", token=token, user=user)

# =========================================================
# ===================== API ROUTES =========================
# =========================================================

# ---------------------------
# REGISTER API
# ---------------------------
@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json()

    if not data:
        return jsonify({"message": "No data"}), 400

    if User.query.filter_by(email=data["email"]).first():
        return jsonify({"message": "Email exists"}), 400

    hashed_password = bcrypt.hashpw(
        data["password"].encode(), bcrypt.gensalt()
    )

    secret = pyotp.random_base32()

    user = User(
        name=data["name"],
        email=data["email"],
        password=hashed_password,
        role=data["role"],
        secret=secret
    )

    db.session.add(user)
    db.session.commit()

    return jsonify({"message": "User created ✅"})

# ---------------------------
# LOGIN API
# ---------------------------
@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json()

    user = User.query.filter_by(email=data["email"]).first()

    if not user:
        return jsonify({"message": "User not found"}), 404

    if not bcrypt.checkpw(data["password"].encode(), user.password):
        return jsonify({"message": "Wrong password"}), 401

    token = jwt.encode({
        "email": user.email,
        "role": user.role,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
    }, SECRET_KEY, algorithm="HS256")

    return jsonify({
        "message": "Login success",
        "token": token
    })

# ---------------------------
# GET ALL USERS (ADMIN ONLY)
# ---------------------------
@app.route("/api/users", methods=["GET"])
def get_users():
    data, error = verify_token()

    if error:
        return jsonify({"message": error}), 401

    role = data["role"]

    # 👑 admin → كل users
    if role == "admin":
        users = User.query.all()

    # 📊 manager → users بس
    elif role == "manager":
        users = User.query.filter(User.role == "user").all()

    # 🙋‍♂️ user → ملوش access
    else:
        return jsonify({"message": "Access denied"}), 403

    result = []
    for u in users:
        result.append({
            "id": u.id,
            "name": u.name,
            "email": u.email,
            "role": u.role
        })

    return jsonify({"users": result})
    
# ---------------------------
# PROFILE (ANY USER)
# ---------------------------
@app.route("/api/profile", methods=["GET"])
def profile_api():
    data, error = verify_token()

    if error:
        return jsonify({"message": error}), 401

    return jsonify(data)

# ---------------------------
if __name__ == "__main__":
    app.run(debug=True)