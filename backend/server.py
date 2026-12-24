#!/usr/bin/env python3
import hashlib, hmac, json, os, re, secrets, sqlite3, threading, time, traceback, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---- Settings you can change ----
SYSTEM_PROMPT = 'You are a helpful assistant.'
ALLOW_SIGNUP = True          # set to False to stop new registrations
OLLAMA = os.environ.get('OLLAMA_URL', 'http://127.0.0.1:11434')
PORT = 8000
MODEL_NAMES = {'Ask Umar': 'llama3.2:1b'}
SESSION_DAYS = 30
MEMORY_MODEL = 'llama3.2:1b'   # model that picks out facts about the user
MEMORY_LIMIT = 20              # how many remembered facts go into each chat
MEMORY_PROMPT = '''Extract facts the user states about themselves (name, job, city, likes, projects).
Return JSON: {"facts": ["..."]}. Each fact is one short sentence starting with "The user".
If the message has no personal facts (questions, requests, greetings), return {"facts": []}.

Examples:
"my name is Sara" -> {"facts": ["The user's name is Sara."]}
"who am I?" -> {"facts": []}
"I live in Berlin and work as a nurse" -> {"facts": ["The user lives in Berlin.", "The user works as a nurse."]}
"write me a poem" -> {"facts": []}'''
# ---------------------------------

DB = os.path.join(os.environ.get('STATE_DIRECTORY', '.'), 'chat.db')
COOKIE = 'mychat_sid'


def connect():
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def rows(sql, args=()):
    con = connect()
    try:
        return con.execute(sql, args).fetchall()
    finally:
        con.close()


def execute(sql, args=()):
    con = connect()
    try:
        with con:
            return con.execute(sql, args).lastrowid
    finally:
        con.close()


def init_db():
    con = connect()
    con.executescript('''
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,
            salt BLOB NOT NULL, pw BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
            created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS chats(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
            title TEXT NOT NULL, updated REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL,
            role TEXT NOT NULL, content TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS memories(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL,
            fact TEXT NOT NULL, created REAL NOT NULL, UNIQUE(user_id, fact));
    ''')
    con.close()


def hash_pw(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600_000)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def start_messages(user_id):
    messages = [{'role': 'system', 'content': SYSTEM_PROMPT}]
    found = rows('SELECT fact FROM memories WHERE user_id = ? ORDER BY id DESC LIMIT ?',
                 (user_id, MEMORY_LIMIT))
    if found:
        facts = '\n'.join('- ' + r['fact'] for r in reversed(found))
        messages.append({'role': 'user', 'content':
                         'Before we start, remember these facts about me (I am the user):\n' + facts})
        messages.append({'role': 'assistant', 'content':
                         'Got it. I know these facts about you and will use them when I answer.'})
    return messages


def remember(user_id, text):
    try:
        payload = json.dumps({
            'model': MEMORY_MODEL,
            'stream': False,
            'options': {'temperature': 0},
            'format': {'type': 'object',
                       'properties': {'facts': {'type': 'array', 'items': {'type': 'string'}}},
                       'required': ['facts']},
            'messages': [{'role': 'system', 'content': MEMORY_PROMPT},
                         {'role': 'user', 'content': text[:2000]}],
        }).encode()
        request = urllib.request.Request(OLLAMA + '/api/chat', data=payload,
                                         headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(request, timeout=120) as resp:
            content = json.load(resp)['message']['content']
        facts = json.loads(content).get('facts', [])
        for fact in (facts if isinstance(facts, list) else [])[:5]:
            fact = str(fact).strip()[:200]
            if fact:
                execute('INSERT OR IGNORE INTO memories(user_id, fact, created) VALUES(?,?,?)',
                        (user_id, fact, time.time()))
    except Exception:
        traceback.print_exc()


class Handler(BaseHTTPRequestHandler):
    def send_json(self, obj, status=200, cookie=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        try:
            length = min(int(self.headers.get('Content-Length') or 0), 1_000_000)
            data = json.loads(self.rfile.read(length) or b'{}')
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def token(self):
        for part in self.headers.get('Cookie', '').split(';'):
            key, _, value = part.strip().partition('=')
            if key == COOKIE:
                return value
        return None

    def current_user(self):
        token = self.token()
        if not token:
            return None
        found = rows('SELECT u.id, u.email FROM sessions s JOIN users u ON u.id = s.user_id '
                     'WHERE s.token = ? AND s.created > ?',
                     (sha(token), time.time() - SESSION_DAYS * 86400))
        return found[0] if found else None

    def start_session(self, user_id, email):
        token = secrets.token_urlsafe(32)
        execute('INSERT INTO sessions(token, user_id, created) VALUES(?,?,?)',
                (sha(token), user_id, time.time()))
        cookie = f'{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_DAYS * 86400}'
        self.send_json({'email': email}, cookie=cookie)

    def owns(self, user, chat_id):
        return bool(rows('SELECT 1 FROM chats WHERE id = ? AND user_id = ?', (chat_id, user['id'])))

    def do_GET(self):
        self.route('GET')

    def do_POST(self):
        self.route('POST')

    def do_DELETE(self):
        self.route('DELETE')

    def route(self, method):
        try:
            path = self.path.split('?')[0]
            if method == 'POST' and path == '/app/signup':
                return self.signup()
            if method == 'POST' and path == '/app/login':
                return self.login()
            user = self.current_user()
            if not user:
                return self.send_json({'error': 'Please log in'}, 401)
            match = re.fullmatch(r'/app/chats/(\d+)', path)
            if method == 'GET' and path == '/app/me':
                return self.send_json({'email': user['email']})
            if method == 'POST' and path == '/app/logout':
                return self.logout()
            if method == 'GET' and path == '/app/models':
                return self.models()
            if method == 'GET' and path == '/app/chats':
                return self.list_chats(user)
            if method == 'GET' and match:
                return self.get_chat(user, int(match.group(1)))
            if method == 'DELETE' and match:
                return self.delete_chat(user, int(match.group(1)))
            if method == 'POST' and path == '/app/chat':
                return self.chat(user)
            self.send_json({'error': 'Not found'}, 404)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            traceback.print_exc()
            try:
                self.send_json({'error': 'Server error'}, 500)
            except Exception:
                pass

    def signup(self):
        if not ALLOW_SIGNUP:
            return self.send_json({'error': 'Registration is closed'}, 403)
        data = self.read_json()
        email = str(data.get('email') or '').strip().lower()
        password = str(data.get('password') or '')
        if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email) or len(email) > 200:
            return self.send_json({'error': 'Enter a valid email'}, 400)
        if not 8 <= len(password) <= 200:
            return self.send_json({'error': 'Password must be at least 8 characters'}, 400)
        salt = secrets.token_bytes(16)
        try:
            user_id = execute('INSERT INTO users(email, salt, pw) VALUES(?,?,?)',
                              (email, salt, hash_pw(password, salt)))
        except sqlite3.IntegrityError:
            return self.send_json({'error': 'This email is already registered'}, 400)
        self.start_session(user_id, email)

    def login(self):
        data = self.read_json()
        email = str(data.get('email') or '').strip().lower()
        password = str(data.get('password') or '')[:200]
        found = rows('SELECT id, salt, pw FROM users WHERE email = ?', (email,))
        if not found or not hmac.compare_digest(found[0]['pw'], hash_pw(password, found[0]['salt'])):
            return self.send_json({'error': 'Wrong email or password'}, 401)
        self.start_session(found[0]['id'], email)

    def logout(self):
        token = self.token()
        if token:
            execute('DELETE FROM sessions WHERE token = ?', (sha(token),))
        self.send_json({}, cookie=f'{COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0')

    def models(self):
        try:
            with urllib.request.urlopen(OLLAMA + '/api/tags', timeout=10) as resp:
                names = [m['name'] for m in json.load(resp).get('models', [])]
        except Exception:
            return self.send_json({'error': 'Cannot reach Ollama'}, 502)
        self.send_json({'models': list(MODEL_NAMES)})

    def list_chats(self, user):
        found = rows('SELECT id, title FROM chats WHERE user_id = ? ORDER BY updated DESC', (user['id'],))
        self.send_json({'chats': [{'id': r['id'], 'title': r['title']} for r in found]})

    def get_chat(self, user, chat_id):
        if not self.owns(user, chat_id):
            return self.send_json({'error': 'Chat not found'}, 404)
        found = rows('SELECT role, content FROM messages WHERE chat_id = ? ORDER BY id', (chat_id,))
        self.send_json({'messages': [{'role': r['role'], 'content': r['content']} for r in found]})

    def delete_chat(self, user, chat_id):
        if not self.owns(user, chat_id):
            return self.send_json({'error': 'Chat not found'}, 404)
        execute('DELETE FROM messages WHERE chat_id = ?', (chat_id,))
        execute('DELETE FROM chats WHERE id = ?', (chat_id,))
        self.send_json({})

    def chat(self, user):
        data = self.read_json()
        text = str(data.get('message') or '').strip()
        model = MODEL_NAMES.get(str(data.get('model') or ''))
        chat_id = data.get('chat_id')
        if not text or not model:
            return self.send_json({'error': 'Missing message or model'}, 400)
        if chat_id is not None:
            if not isinstance(chat_id, int) or not self.owns(user, chat_id):
                return self.send_json({'error': 'Chat not found'}, 404)
        else:
            chat_id = execute('INSERT INTO chats(user_id, title, updated) VALUES(?,?,?)',
                              (user['id'], text[:40], time.time()))
        execute('INSERT INTO messages(chat_id, role, content) VALUES(?,?,?)', (chat_id, 'user', text))
        history = [{'role': r['role'], 'content': r['content']} for r in
                   rows('SELECT role, content FROM messages WHERE chat_id = ? ORDER BY id', (chat_id,))]
        payload = json.dumps({
            'model': model,
            'stream': True,
            'messages': start_messages(user['id']) + history,
        }).encode()
        try:
            request = urllib.request.Request(OLLAMA + '/api/chat', data=payload,
                                             headers={'Content-Type': 'application/json'})
            resp = urllib.request.urlopen(request, timeout=600)
        except Exception as e:
            return self.send_json({'error': 'Ollama error: ' + str(e)}, 502)

        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('X-Chat-Id', str(chat_id))
        self.end_headers()
        answer = ''
        try:
            with resp:
                for line in resp:
                    if not line.strip():
                        continue
                    obj = json.loads(line)
                    if obj.get('error'):
                        self.wfile.write(('\n[Error: ' + str(obj['error']) + ']').encode())
                        break
                    piece = (obj.get('message') or {}).get('content') or ''
                    if piece:
                        answer += piece
                        self.wfile.write(piece.encode())
                        self.wfile.flush()
        except Exception:
            pass  # the browser pressed Stop or disconnected; keep what we have
        if answer:
            execute('INSERT INTO messages(chat_id, role, content) VALUES(?,?,?)',
                    (chat_id, 'assistant', answer))
        execute('UPDATE chats SET updated = ? WHERE id = ?', (time.time(), chat_id))
        threading.Thread(target=remember, args=(user['id'], text), daemon=True).start()


if __name__ == '__main__':
    init_db()
    ThreadingHTTPServer((os.environ.get('HOST', '127.0.0.1'), PORT), Handler).serve_forever()
