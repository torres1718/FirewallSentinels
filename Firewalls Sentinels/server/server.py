from flask import Flask, request, jsonify, render_template, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, UserMixin, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from models import db, Report, User, Agent
import os
import ssl
import secrets
import logging
from datetime import datetime
import requests
from sqlalchemy import func, or_

# Configurar logs
if not os.path.exists('logs'):
    os.makedirs('logs')

logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler('logs/server.log'),
        logging.StreamHandler()
    ]
)

app = Flask(__name__)
app.secret_key = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://postgres:ROOT@localhost/firewall_sentinels'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db.init_app(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# ============================
#  Registro de agentes
# ============================

@app.route('/register_agent_form', methods=['GET', 'POST'])
@login_required
def register_agent_form():
    if request.method == 'POST':
        hostname = request.form['hostname']
        if Agent.query.filter_by(hostname=hostname).first():
            return render_template('register_agent.html', error="Ya existe un agente con ese hostname.")

        api_key = secrets.token_hex(32)
        new_agent = Agent(hostname=hostname, api_key=api_key)
        db.session.add(new_agent)
        db.session.commit()
        return render_template('register_agent.html', success=f"Agente '{hostname}' registrado con API KEY: {api_key}")
    return render_template('register_agent.html')

# ============================
#  Validación de agentes
# ============================

def validate_api_key(api_key):
    agent = Agent.query.filter_by(api_key=api_key, active=True).first()
    return agent is not None

# ============================
#  Recepción de reportes YARA
# ============================

@app.route('/api/report', methods=['POST'])
def receive_report():
    api_key = request.headers.get('X-API-KEY')
    if not api_key or not validate_api_key(api_key):
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.json
    new_report = Report(
        hostname=data['hostname'],
        file_path=data['file_path'],
        threat_detected=data['threat_detected'],
        signature=data['signature'],
        quarantined=data.get('quarantined', False)
    )
    db.session.add(new_report)
    db.session.commit()

    logging.info(f"Reporte recibido: {data}")
    return jsonify({"message": "Reporte recibido"}), 200

# ============================
#  API de reportes para dashboard
# ============================

@app.route('/api/reports')
@login_required
def api_reports():
    query = Report.query
    search = request.args.get('search')
    threat = request.args.get('threat')
    quarantine = request.args.get('quarantine')

    if search:
        query = query.filter(
            (Report.hostname.ilike(f"%{search}%")) |
            (Report.file_path.ilike(f"%{search}%")) |
            (Report.signature.ilike(f"%{search}%"))
        )
    if threat == "true":
        query = query.filter_by(threat_detected=True)
    elif threat == "false":
        query = query.filter_by(threat_detected=False)

    if quarantine == "true":
        query = query.filter_by(quarantined=True)
    elif quarantine == "false":
        query = query.filter_by(quarantined=False)

    reports = query.order_by(Report.timestamp.desc()).all()

    data = [{
        'timestamp': r.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
        'hostname': r.hostname,
        'file_path': r.file_path,
        'threat_detected': r.threat_detected,
        'signature': r.signature,
        'quarantined': r.quarantined
    } for r in reports]

    return jsonify(data)

# ============================
#  Autenticación de usuarios
# ============================

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('index'))
        return render_template('login.html', error='Usuario o contraseña incorrecta.')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

# ============================
#  Dashboard principal
# ============================

@app.route('/')
@login_required
def index():
    return render_template('dashboard.html')

# ============================
#  Descarga de reglas YARA
# ============================

@app.route('/yara_rules', methods=['GET'])
@login_required
def download_yara_rules():
    yara_path = os.path.join('yara', 'malware_rule.yar')
    if os.path.exists(yara_path):
        return open(yara_path, 'rb').read(), 200, {'Content-Type': 'application/octet-stream'}
    else:
        return jsonify({'error': 'No yara rules found'}), 404

# ============================
#  Actualización de reglas YARA para agentes
# ============================

@app.route('/api/yara/update', methods=['GET'])
def yara_update():
    base_dir = os.path.abspath(os.path.dirname(__file__))
    yara_file_path = os.path.join(base_dir, "..", "signatures", "malware_rule.yar")
    try:
        with open(yara_file_path, "r") as f:
            yara_content = f.read()
        return yara_content, 200
    except Exception as e:
        logging.error(f"Error sirviendo YARA update: {e}")
        return jsonify({"error": "No se pudo servir reglas YARA"}), 500

# ============================
#  Panel de agentes
# ============================

@app.route('/api/agents')
@login_required
def api_agents():
    agents = Agent.query.all()
    result = []

    for agent in agents:
        count = Report.query.filter_by(hostname=agent.hostname).count()
        last_activity = db.session.query(func.max(Report.timestamp)) \
                                  .filter_by(hostname=agent.hostname).scalar()
        result.append({
            'id': agent.id,
            'hostname': agent.hostname,
            'active': agent.active,
            'report_count': count,
            'last_activity': last_activity.strftime("%Y-%m-%d %H:%M:%S") if last_activity else "Sin actividad",
            'api_key': agent.api_key

        })

    return jsonify(result)

@app.route('/api/agents/<int:agent_id>/toggle', methods=['POST'])
@login_required
def toggle_agent(agent_id):
    agent = Agent.query.get(agent_id)
    if not agent:
        return jsonify({'error': 'Agente no encontrado'}), 404

    agent.active = not agent.active
    db.session.commit()
    return jsonify({'success': True, 'active': agent.active})

@app.route('/agents')
@login_required
def agents():
    return render_template('agents.html')

# ============================
#  Reportes paginados
# ============================

@app.route('/api/reports_paginated')
@login_required
def reports_paginated():
    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 10))
    q = request.args.get('q', '').strip().lower()
    threat = request.args.get('threat', 'all')
    quarantine = request.args.get('quarantine', 'all')

    query = Report.query

    if q:
        query = query.filter(or_(
            Report.hostname.ilike(f'%{q}%'),
            Report.file_path.ilike(f'%{q}%')
        ))

    if threat == 'true':
        query = query.filter(Report.threat_detected == True)
    elif threat == 'false':
        query = query.filter(Report.threat_detected == False)

    if quarantine == 'true':
        query = query.filter(Report.quarantined == True)
    elif quarantine == 'false':
        query = query.filter(Report.quarantined == False)

    total = query.count()
    reports = query.order_by(Report.timestamp.desc()) \
                   .offset((page - 1) * per_page) \
                   .limit(per_page).all()

    data = [{
        'timestamp': r.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
        'hostname': r.hostname,
        'file_path': r.file_path,
        'threat_detected': r.threat_detected,
        'signature': r.signature,
        'quarantined': r.quarantined
    } for r in reports]

    return jsonify({
        'total': total,
        'reports': data
    })

# ============================
#  Inicialización del servidor
# ============================

if __name__ == "__main__":
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    cert_path = os.path.join(base_dir, 'certs', 'server.crt')
    key_path = os.path.join(base_dir, 'certs', 'server.key')

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)

    with app.app_context():
        db.create_all()
        if not User.query.filter_by(username='admin').first():
            admin = User(username='admin', password=generate_password_hash('admin'))
            db.session.add(admin)
            db.session.commit()

    app.run(host='0.0.0.0', port=5000, ssl_context=context, debug=True, use_reloader=False)
