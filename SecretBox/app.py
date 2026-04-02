import os, json, base64, secrets, hmac, hashlib, csv, io, threading, re
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify, render_template, session, send_file
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
import oracledb
oracledb.defaults.fetch_lobs = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

_sk_file = os.path.join(BASE_DIR, 'secret_key.bin')
if os.path.exists(_sk_file):
    with open(_sk_file, 'rb') as f:
        _SECRET = f.read()
else:
    _SECRET = secrets.token_bytes(32)
    with open(_sk_file, 'wb') as f:
        f.write(_SECRET)

HMAC_SECRET        = b'hmac_clave_servicio_2024'
TOKEN_EXPIRY_HOURS = 24

app = Flask(__name__)
app.secret_key = _SECRET
app.config['SQLALCHEMY_DATABASE_URI'] = (
    "oracle+oracledb://system:nueva123@localhost:1521/XE"
)

app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
    "implicit_returning": False
}

app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SESSION_COOKIE_HTTPONLY']  = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

db = SQLAlchemy(app)
from sqlalchemy import Sequence

_token_locks: dict = {}
_lock_mutex = threading.Lock()

def _get_token_lock(token):
    with _lock_mutex:
        if token not in _token_locks:
            _token_locks[token] = threading.Lock()
        return _token_locks[token]

# ── Modelos ──────────────────────────────────────────
class User(db.Model):
    __tablename__ = 'cv_users'
    id = db.Column(db.Integer, db.Sequence('cv_user_seq'), primary_key=True)
    username      = db.Column(db.String(80),  unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=True)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)
    is_active     = db.Column(db.Boolean,  default=True)
    texts         = db.relationship('EncryptedText', backref='owner', lazy=True)

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)
    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)
    def to_dict(self):
        return {'id': self.id, 'username': self.username,
                'email': self.email, 'created_at': self.created_at.isoformat()}

class ServiceKey(db.Model):
    __tablename__   = 'cv_service_keys'
    id = db.Column(db.Integer, db.Sequence('cv_svckey_seq'), primary_key=True)
    private_key_pem = db.Column(db.Text, nullable=False)
    public_key_pem  = db.Column(db.Text, nullable=False)
    created_at      = db.Column(db.DateTime, default=datetime.utcnow)
    is_active       = db.Column(db.Boolean, default=True)

class EncryptedText(db.Model):
    __tablename__    = 'cv_encrypted_texts'
    id = db.Column(db.Integer, db.Sequence('cv_enctext_seq'), primary_key=True)
    user_id          = db.Column(db.Integer, db.ForeignKey('cv_users.id'), nullable=False)
    label            = db.Column(db.String(200), nullable=True)
    cipher_blob      = db.Column(db.Text, nullable=False)
    hmac_hash        = db.Column(db.String(64),  nullable=False)
    content_hash     = db.Column(db.String(64),  nullable=False)
    token            = db.Column(db.String(100), unique=True, nullable=False)
    token_expires_at = db.Column(db.DateTime, nullable=False)
    is_used          = db.Column(db.Boolean, default=False)
    is_deleted       = db.Column(db.Boolean, default=False)
    created_at       = db.Column(db.DateTime, default=datetime.utcnow)
    usages           = db.relationship('TokenUsage', backref='encrypted_text', lazy=True)

    def is_expired(self):
        return datetime.utcnow() > self.token_expires_at
    def get_status(self):
        if self.is_deleted:   return 'deleted'
        if self.is_used:      return 'used'
        if self.is_expired(): return 'expired'
        return 'active'

class TokenUsage(db.Model):
    __tablename__       = 'cv_token_usages'
    id = db.Column(db.Integer, db.Sequence('cv_tokenuse_seq'), primary_key=True)
    encrypted_text_id   = db.Column(db.Integer, db.ForeignKey('cv_encrypted_texts.id'), nullable=True)
    token_attempted     = db.Column(db.String(100), nullable=False)
    used_at             = db.Column(db.DateTime, default=datetime.utcnow)
    ip_address          = db.Column(db.String(45),  nullable=True)
    user_agent          = db.Column(db.String(500), nullable=True)
    success             = db.Column(db.Boolean, default=False)
    error_type          = db.Column(db.String(50),  nullable=True)
    device_type         = db.Column(db.String(50),  nullable=True)
    browser             = db.Column(db.String(100), nullable=True)
    os_info             = db.Column(db.String(100), nullable=True)
    referer             = db.Column(db.String(500), nullable=True)
    accessed_by_user_id = db.Column(db.Integer, db.ForeignKey('cv_users.id'), nullable=True)

class AuditLog(db.Model):
    __tablename__ = 'cv_audit_logs'
    id = db.Column(db.Integer, db.Sequence('cv_auditlog_seq'), primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey('cv_users.id'), nullable=True)
    action     = db.Column(db.String(100), nullable=False)
    details    = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45),  nullable=True)
    user_agent = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# ── Cifrado ──────────────────────────────────────────
def get_or_create_service_key():
    key = ServiceKey.query.filter_by(is_active=True).first()
    if not key:
        priv = rsa.generate_private_key(
            public_exponent=65537, key_size=2048, backend=default_backend())
        key = ServiceKey(
            private_key_pem=priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()).decode(),
            public_key_pem=priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo).decode())
        db.session.add(key)
        db.session.commit()
    return key

def _compute_hmac(data):
    return hmac.new(HMAC_SECRET, data.encode('utf-8'), hashlib.sha256).hexdigest()

def encrypt_text(plaintext):
    svc = get_or_create_service_key()
    pub = serialization.load_pem_public_key(svc.public_key_pem.encode(), backend=default_backend())
    aes_key    = AESGCM.generate_key(bit_length=256)
    nonce      = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode('utf-8'), None)
    enc_key    = pub.encrypt(aes_key, padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    blob_str = json.dumps({'ek': base64.b64encode(enc_key).decode(),
                           'n':  base64.b64encode(nonce).decode(),
                           'ct': base64.b64encode(ciphertext).decode()}, sort_keys=True)
    return {'cipher_blob':  base64.b64encode(blob_str.encode()).decode(),
            'hmac_hash':    _compute_hmac(blob_str),
            'content_hash': hashlib.sha256(plaintext.encode('utf-8')).hexdigest()}

def decrypt_text(cipher_blob_b64, stored_hmac):
    svc  = get_or_create_service_key()
    priv = serialization.load_pem_private_key(
        svc.private_key_pem.encode(), password=None, backend=default_backend())
    blob_str = base64.b64decode(cipher_blob_b64).decode('utf-8')
    if not hmac.compare_digest(_compute_hmac(blob_str), stored_hmac):
        raise ValueError('Integrity check failed')
    blob    = json.loads(blob_str)
    aes_key = priv.decrypt(base64.b64decode(blob['ek']), padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    return AESGCM(aes_key).decrypt(
        base64.b64decode(blob['n']), base64.b64decode(blob['ct']), None).decode('utf-8')

def generate_token():
    return secrets.token_urlsafe(32), datetime.utcnow() + timedelta(hours=TOKEN_EXPIRY_HOURS)

def parse_ua(ua):
    u = (ua or '').lower()
    device  = 'Móvil' if any(x in u for x in ['mobile','android','iphone','ipad']) else 'Escritorio'
    browser = next((b for b,k in [('Edge','edg/'),('Chrome','chrome'),
              ('Firefox','firefox'),('Safari','safari')] if k in u), 'Desconocido')
    os_info = next((o for o,k in [('Windows','windows'),('macOS','mac os'),
              ('Android','android'),('iOS','iphone'),('Linux','linux')] if k in u), 'Desconocido')
    return {'device': device, 'browser': browser, 'os': os_info}

# ── Helpers ──────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Autenticación requerida'}), 401
        return f(*args, **kwargs)
    return wrapper

def _log(action, details=None):
    db.session.add(AuditLog(
        user_id=session.get('user_id'), action=action,
        details=json.dumps(details) if details else None,
        ip_address=request.remote_addr,
        user_agent=request.headers.get('User-Agent','')[:500]))

def _get_meta():
    ua   = request.headers.get('User-Agent','')
    info = parse_ua(ua)
    return {'ip': request.headers.get('X-Forwarded-For', request.remote_addr),
            'ua': ua[:500], 'device': info['device'],
            'browser': info['browser'], 'os': info['os'],
            'referer': request.headers.get('Referer','')[:500]}

def _log_token_usage(et_id, token, meta, success, error_type=None):
    db.session.add(TokenUsage(
        encrypted_text_id=et_id, token_attempted=token,
        ip_address=meta['ip'], user_agent=meta['ua'], success=success,
        error_type=error_type, device_type=meta['device'],
        browser=meta['browser'], os_info=meta['os'], referer=meta['referer'],
        accessed_by_user_id=session.get('user_id')))

# ── Rutas ────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/register', methods=['POST'])
def register():
    d = request.get_json() or {}
    username = (d.get('username') or '').strip()
    password = d.get('password') or ''
    email    = (d.get('email') or '').strip()
    if not username or not password:
        return jsonify({'error': 'Usuario y contraseña requeridos'}), 400
    if len(username) < 3:
        return jsonify({'error': 'Usuario debe tener al menos 3 caracteres'}), 400
    if len(password) < 8:
        return jsonify({'error': 'Contraseña debe tener al menos 8 caracteres'}), 400
    if not re.search(r'[A-Z]', password):
        return jsonify({'error': 'La contraseña debe tener al menos una letra mayúscula'}), 400
    if not re.search(r'[0-9]', password):
        return jsonify({'error': 'La contraseña debe tener al menos un número'}), 400
    if not re.search(r'[!@#$%^&*(),.?":{}|<>_\-]', password):
        return jsonify({'error': 'La contraseña debe tener al menos un signo especial (!@#$...)'}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'El usuario ya existe'}), 409
    user = User(username=username, email=email or None)
    user.set_password(password)
    db.session.add(user)
    _log('REGISTER', {'username': username})
    db.session.commit()
    session['user_id'] = user.id
    return jsonify({'user': user.to_dict()}), 201

@app.route('/api/login', methods=['POST'])
def login():
    d = request.get_json() or {}
    username = (d.get('username') or '').strip()
    password = d.get('password') or ''
    user = User.query.filter_by(username=username, is_active=True).first()
    if not user or not user.check_password(password):
        _log('LOGIN_FAILED', {'username': username})
        db.session.commit()
        return jsonify({'error': 'Credenciales inválidas'}), 401
    session['user_id'] = user.id
    _log('LOGIN')
    db.session.commit()
    return jsonify({'user': user.to_dict()})

@app.route('/api/logout', methods=['POST'])
@login_required
def logout():
    _log('LOGOUT')
    db.session.commit()
    session.clear()
    return jsonify({'ok': True})

@app.route('/api/me')
def me():
    uid = session.get('user_id')
    if not uid:
        return jsonify({'authenticated': False})
    user = User.query.get(uid)
    if not user or not user.is_active:
        return jsonify({'authenticated': False})
    return jsonify({'authenticated': True, 'user': user.to_dict()})

@app.route('/api/encrypt', methods=['POST'])
@login_required
def encrypt():
    d     = request.get_json() or {}
    text  = d.get('text') or ''
    label = (d.get('label') or '').strip()
    if not text:
        return jsonify({'error': 'El texto es requerido'}), 400
    uid = session['user_id']
    ch  = hashlib.sha256(text.encode('utf-8')).hexdigest()
    dup = EncryptedText.query.filter_by(user_id=uid, content_hash=ch, is_deleted=False).first()
    if dup:
        return jsonify({'error': 'Ya tienes este texto cifrado', 'duplicate': True,
                        'existing_token': dup.token, 'existing_id': dup.id}), 409
    result     = encrypt_text(text)
    token, exp = generate_token()
    et = EncryptedText(user_id=uid, label=label or None,
                       cipher_blob=result['cipher_blob'], hmac_hash=result['hmac_hash'],
                       content_hash=result['content_hash'], token=token, token_expires_at=exp)
    db.session.add(et)
    _log('ENCRYPT', {'label': label})
    db.session.commit()
    return jsonify({'token': token, 'expires_at': exp.isoformat(), 'id': et.id}), 201

@app.route('/api/decrypt', methods=['POST'])
def decrypt():
    d     = request.get_json() or {}
    token = (d.get('token') or '').strip()
    if not token:
        return jsonify({'error': 'Token requerido'}), 400
    meta = _get_meta()
    lock = _get_token_lock(token)
    with lock:
        et = EncryptedText.query.filter_by(token=token).first()
        if not et or et.is_deleted or et.is_expired() or et.is_used:
            _log_token_usage(et.id if et else None, token, meta, False, 'invalid')
            db.session.commit()
            return jsonify({'error': 'Token inválido'}), 404
        try:
            plaintext = decrypt_text(et.cipher_blob, et.hmac_hash)
        except Exception:
            _log_token_usage(et.id, token, meta, False, 'invalid')
            db.session.commit()
            return jsonify({'error': 'Token inválido'}), 404
        et.is_used = True
        _log_token_usage(et.id, token, meta, True)
        db.session.commit()
        return jsonify({'plaintext': plaintext, 'owner': et.owner.username,
                        'created_at': et.created_at.isoformat(), 'label': et.label})

@app.route('/api/history')
@login_required
def history():
    uid      = session['user_id']
    inc_del  = request.args.get('deleted','false') == 'true'
    q        = EncryptedText.query.filter_by(user_id=uid)
    if not inc_del:
        q = q.filter_by(is_deleted=False)
    texts  = q.order_by(EncryptedText.created_at.desc()).all()
    result = []
    for t in texts:
        usages = [{'used_at': u.used_at.isoformat(), 'ip': u.ip_address,
                   'device': u.device_type, 'browser': u.browser,
                   'os': u.os_info, 'success': u.success}
                  for u in TokenUsage.query.filter_by(encrypted_text_id=t.id)
                                           .order_by(TokenUsage.used_at.desc()).all()]
        result.append({'id': t.id, 'label': t.label,
                       'token': t.token if not t.is_deleted else None,
                       'status': t.get_status(), 'created_at': t.created_at.isoformat(),
                       'expires_at': t.token_expires_at.isoformat(),
                       'is_deleted': t.is_deleted, 'usages': usages,
                       'success_uses': sum(1 for u in usages if u['success']),
                       'failed_attempts': sum(1 for u in usages if not u['success'])})
    return jsonify(result)

@app.route('/api/history/<int:tid>/delete', methods=['POST'])
@login_required
def soft_delete(tid):
    t = EncryptedText.query.filter_by(id=tid, user_id=session['user_id']).first_or_404()
    t.is_deleted = True
    _log('SOFT_DELETE', {'id': tid})
    db.session.commit()
    return jsonify({'ok': True})

@app.route('/api/history/<int:tid>/restore', methods=['POST'])
@login_required
def restore(tid):
    t = EncryptedText.query.filter_by(id=tid, user_id=session['user_id']).first_or_404()
    t.is_deleted = False
    _log('RESTORE', {'id': tid})
    db.session.commit()
    return jsonify({'ok': True})

@app.route('/api/history/<int:tid>/plaintext')
@login_required
def owner_plaintext(tid):
    t = EncryptedText.query.filter_by(id=tid, user_id=session['user_id']).first_or_404()
    if t.is_deleted:
        return jsonify({'error': 'Registro eliminado'}), 403
    try:
        pt = decrypt_text(t.cipher_blob, t.hmac_hash)
        _log('OWNER_VIEW', {'id': tid})
        db.session.commit()
        return jsonify({'plaintext': pt})
    except Exception:
        return jsonify({'error': 'Error al descifrar'}), 500

@app.route('/api/history/export')
@login_required
def export_history():
    uid   = session['user_id']
    user  = User.query.get(uid)
    texts = EncryptedText.query.filter_by(user_id=uid).order_by(EncryptedText.created_at.desc()).all()
    out   = io.StringIO()
    w     = csv.writer(out)
    w.writerow(['ID','Etiqueta','Token','Estado','Creado','Expira','Usos','Fallidos'])
    lbl   = {'active':'Activo','used':'Usado','expired':'Expirado','deleted':'Eliminado'}
    for t in texts:
        ok  = TokenUsage.query.filter_by(encrypted_text_id=t.id, success=True).count()
        bad = TokenUsage.query.filter_by(encrypted_text_id=t.id, success=False).count()
        w.writerow([t.id, t.label or '', t.token if not t.is_deleted else '[ELIMINADO]',
                    lbl.get(t.get_status(), t.get_status()),
                    t.created_at.strftime('%Y-%m-%d %H:%M'),
                    t.token_expires_at.strftime('%Y-%m-%d %H:%M'), ok, bad])
    out.seek(0)
    _log('EXPORT')
    db.session.commit()
    fname = f'historial_{user.username}_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.csv'
    return send_file(io.BytesIO(out.getvalue().encode('utf-8-sig')),
                     mimetype='text/csv', as_attachment=True, download_name=fname)

# ── Inicializar ──────────────────────────────────────
def init_db():
    with app.app_context():
        db.create_all()
        get_or_create_service_key()
        print('✓ Base de datos Oracle lista')
        print('✓ Par RSA-2048 del servicio listo')

if __name__ == '__main__':
    init_db()
    print('\n Secrect Box en http://localhost:5000\n')
    app.run(debug=True, host='0.0.0.0', port=5000)