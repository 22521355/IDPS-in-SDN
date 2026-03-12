from flask import Flask, render_template
from flask_socketio import SocketIO
from flask_cors import CORS
import threading

# Global references
socketio = None
flask_app = None
idps_controller = None
_lock = threading.Lock()


def create_app(controller=None):
    """
    Create and configure Flask application
    
    Args:
        controller: Reference to SDN_IDPS Ryu application
    """
    global flask_app, socketio, idps_controller
    
    flask_app = Flask(__name__, 
                      template_folder='../templates',
                      static_folder='../static')
    flask_app.config['SECRET_KEY'] = 'sdn-idps-secret-key-2024'
    
    # Enable CORS
    CORS(flask_app, resources={r"/api/*": {"origins": "*"}})
    
    # Initialize SocketIO
    socketio = SocketIO(flask_app, 
                        cors_allowed_origins="*",
                        async_mode='threading')
    
    # Store controller reference
    idps_controller = controller
    
    # Register blueprints - sử dụng relative import hoặc importlib
    try:
        from web.routes import api_bp
    except ImportError:
        from .routes import api_bp
    flask_app.register_blueprint(api_bp)
    
    # Register SocketIO events
    try:
        from web.events import register_events
    except ImportError:
        from .events import register_events
    register_events(socketio)
    
    # Register main routes
    register_main_routes(flask_app)
    
    return flask_app, socketio


def register_main_routes(app):
    """Register main page routes"""
    
    @app.route('/')
    def index():
        return render_template('dashboard.html')
    
    @app.route('/dashboard')
    def dashboard():
        return render_template('dashboard.html')
    
    @app.route('/flows')
    def flows():
        return render_template('flows.html')
    
    @app.route('/alerts')
    def alerts():
        return render_template('alerts.html')
    
    @app.route('/blocked')
    def blocked():
        return render_template('blocked.html')
    
    @app.route('/ratelimit')
    def ratelimit():
        return render_template('ratelimit.html')
    
    @app.route('/topology')
    def topology():
        return render_template('topology.html')
    
    @app.route('/config')
    def config():
        return render_template('config.html')

    @app.route('/ip-lists')
    def ip_lists():
        return render_template('ip_lists.html')


def get_controller():
    """Get reference to IDPS controller"""
    global idps_controller
    return idps_controller


def get_socketio():
    """Get SocketIO instance"""
    global socketio
    return socketio


def emit_event(event_name, data):
    """
    Emit event to all connected clients
    Thread-safe wrapper for socketio.emit
    """
    global socketio
    if socketio:
        with _lock:
            socketio.emit(event_name, data)


def run_server(host='0.0.0.0', port=5000):
    """Run Flask server with SocketIO"""
    global flask_app, socketio
    if flask_app and socketio:
        socketio.run(flask_app, host=host, port=port, 
                     debug=False, use_reloader=False)
