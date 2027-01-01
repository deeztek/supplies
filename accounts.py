import re
import sys
from flask import abort, g, request, jsonify, Response
from werkzeug.security import generate_password_hash, check_password_hash


def login_name(value):
    return isinstance(value, str) and re.fullmatch('[a-zA-Z0-9_.-]{1,64}', value)


def valid_password(value):
    return isinstance(value, str) and 12 <= len(value) <= 128


def initialize(db):
    with db() as con:
        con.execute('LOCK TABLE accounts IN EXCLUSIVE MODE')
        if con.execute('SELECT 1 FROM accounts LIMIT 1').fetchone():
            return
        name, password = [s.split(':',1)[1].strip() for s in sys.stdin.read().strip().splitlines()[:2]]
        if not login_name(name) or not valid_password(password):
            raise SystemExit('Invalid bootstrap credentials')
        con.execute('INSERT INTO accounts VALUES (%s,%s,true)', (name,generate_password_hash(password)))


def register(app, db):
    with db() as con:
        con.execute('CREATE TABLE IF NOT EXISTS accounts (username text PRIMARY KEY, hash text NOT NULL, admin boolean NOT NULL)')

    @app.get('/health')
    def health():
        return 'ok'

    @app.before_request
    def authenticate():
        if request.endpoint == 'health':
            return
        auth = request.authorization
        if auth and auth.type == 'basic' and login_name(auth.username) and isinstance(auth.password,str) and len(auth.password)<=128:
            with db() as con:
                row = con.execute('SELECT hash, admin FROM accounts WHERE username=%s',(auth.username,)).fetchone()
            if row and check_password_hash(row[0],auth.password):
                g.username,g.admin=auth.username,row[1]
                return
        return Response('Sign in required',401,{'WWW-Authenticate':'Basic realm="Supplies", charset="UTF-8"'})

    @app.route('/accounts', methods=['GET','POST'])
    def accounts():
        with db() as con:
            if request.method=='POST':
                if request.headers.get('X-Supplies')!='1' or not request.is_json:
                    abort(400)
                body=request.get_json()
                name=body.get('username')
                action=body.get('action')
                if not login_name(name) or action not in ('add','remove','password'):
                    abort(400,'Check username or action.')
                con.execute('LOCK TABLE accounts IN EXCLUSIVE MODE')
                current=con.execute('SELECT admin, hash FROM accounts WHERE username=%s',(g.username,)).fetchone()
                if not current or not check_password_hash(current[1],request.authorization.password):
                    abort(400,'Sign in again.')
                if not current[0] and not (name==g.username and action=='password'):
                    abort(400,'Administrator required.')
                found=con.execute('SELECT admin FROM accounts WHERE username=%s',(name,)).fetchone()
                if action=='remove':
                    if name==g.username:
                        abort(400,'You cannot remove your own account.')
                    if not found:
                        abort(400,'Account no longer exists.')
                    con.execute('DELETE FROM accounts WHERE username=%s',(name,))
                else:
                    password=body.get('password')
                    if not valid_password(password):
                        abort(400,'Use 12 to 128 characters.')
                    digest=generate_password_hash(password)
                    if action=='add':
                        if found:
                            abort(400,'Username already exists.')
                        con.execute('INSERT INTO accounts VALUES (%s,%s,%s)',(name,digest,body.get('admin') is True))
                    else:
                        if not found:
                            abort(400,'Account no longer exists.')
                        con.execute('UPDATE accounts SET hash=%s WHERE username=%s',(digest,name))
                return {'saved':True}
            rows=con.execute('SELECT username,admin FROM accounts WHERE %s OR username=%s ORDER BY username',(g.admin,g.username))
            return jsonify([dict(username=n,admin=a) for n,a in rows])
