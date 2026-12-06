import asyncio
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch
import asyncssh
import pytest
from alembic import command
from alembic.config import Config
from pathlib import Path
from sqlalchemy import text
from fastapi.testclient import TestClient
from sqlalchemy import select
from app.config import settings
from app.db import Base, SessionLocal, engine, now
from app.models import User, AuthSession, VM, VMAccess, TerminalTicket, AuditEvent
from app.main import app, reserve_ticket
from app.security import digest, hasher, can_connect
from app.ssh import pinned_hosts, resize_message

HEADERS = {"origin": settings.public_origin, "x-securegate-csrf": "1"}

@pytest.fixture(autouse=True)
def database(monkeypatch):
    monkeypatch.setattr(settings, "recording_enabled", False)
    if not settings.database_url.endswith('/securegate_test'):
        pytest.skip('Set DATABASE_URL to an isolated PostgreSQL database named securegate_test')
    Base.metadata.drop_all(engine)
    with engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    config = Config(str(Path(__file__).resolve().parents[1] / 'alembic.ini'))
    config.set_main_option('script_location', str(Path(__file__).resolve().parents[1] / 'migrations'))
    command.upgrade(config, 'head')
    with SessionLocal() as db:
        db.add_all([User(username='admin', email='admin@example.test', password_hash=hasher.hash('correct-password'), role='admin'),
                    User(username='alice', email='alice@example.test', password_hash=hasher.hash('correct-password'), role='user')])
        db.commit()
    yield
    Base.metadata.drop_all(engine)

@pytest.fixture
def client():
    with TestClient(app, base_url=settings.public_origin) as client:
        yield client

def login(client, username='admin'):
    response = client.post('/api/auth/login', headers=HEADERS, json={'username': username, 'password': 'correct-password'})
    assert response.status_code == 200

@pytest.fixture
def vm(client):
    login(client)
    key = asyncssh.generate_private_key('ssh-ed25519')
    body = {'hostname': 'test-vm', 'ip_address': '127.0.0.1', 'username': 'test', 'environment': 'test',
            'credential_ref': 'test-key', 'host_key_pem': key.export_public_key().decode(),
            'host_key_fingerprint': key.get_fingerprint()}
    response = client.post('/api/admin/vms', headers=HEADERS, json=body)
    assert response.status_code == 201, response.text
    return response.json()['id']

def test_auth_csrf_and_logout(client):
    assert client.get('/api/auth/me').status_code == 401
    assert client.post('/api/auth/login', json={'username': 'admin', 'password': 'correct-password'}).status_code == 403
    login(client)
    assert client.get('/api/auth/me').json()['role'] == 'admin'
    cookie = client.cookies.get('securegate_session')
    with SessionLocal() as db:
        assert db.scalar(select(AuthSession)).token_hash == digest(cookie)
    assert client.post('/api/auth/logout', headers=HEADERS).status_code == 204
    assert client.get('/api/auth/me').status_code == 401

def test_assignments_and_single_use_ticket(client, vm):
    login(client, 'alice')
    assert client.get('/api/vms').json() == []
    assert client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).status_code == 403
    login(client)
    assert client.put(f'/api/admin/vms/{vm}/access/2', headers=HEADERS).status_code == 204
    login(client, 'alice')
    assert client.get('/api/vms').json()[0]['id'] == vm
    ticket = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    assert reserve_ticket(ticket) is not None
    assert reserve_ticket(ticket) is None

def test_revoked_and_expired_ticket(client, vm):
    ticket = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    client.post('/api/auth/logout', headers=HEADERS)
    assert reserve_ticket(ticket) is None
    login(client)
    ticket = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    with SessionLocal() as db:
        row = db.scalar(select(TerminalTicket).where(TerminalTicket.token_hash == digest(ticket)))
        row.expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert reserve_ticket(ticket) is None

def test_host_key_pin_and_protocol(client, vm):
    with SessionLocal() as db:
        machine = db.get(VM, vm)
        assert pinned_hosts(machine)
        machine.host_key_fingerprint = 'SHA256:wrong'
        with pytest.raises(ValueError): pinned_hosts(machine)
    assert resize_message('{"type":"resize","cols":80,"rows":24}') == (80, 24)
    for message in ['{}', '{"type":"resize","cols":0,"rows":24}', '{"type":"resize","cols":true,"rows":24}']:
        with pytest.raises(ValueError): resize_message(message)

def test_rate_limit(client):
    for _ in range(10):
        assert client.post('/api/auth/login', headers=HEADERS, json={'username': 'missing', 'password': 'wrong'}).status_code == 401
    assert client.post('/api/auth/login', headers=HEADERS, json={'username': 'missing', 'password': 'wrong'}).status_code == 429

def test_concurrency_cap(client, vm):
    for _ in range(settings.terminal_concurrency):
        ticket = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
        assert reserve_ticket(ticket)
    ticket = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    assert reserve_ticket(ticket) is None

def test_websocket_origin_and_cleanup(client, vm):
    ticket = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f'/ws/terminal?ticket={ticket}', headers={'origin': 'https://evil.example'}): pass
    async def fake_bridge(ws, machine, check):
        assert await check()
        await ws.send_bytes(b'terminal ready')
        await ws.receive_bytes()
    with patch('app.main.bridge', fake_bridge):
        with client.websocket_connect(f'/ws/terminal?ticket={ticket}', headers={'origin': settings.public_origin}) as ws:
            assert ws.receive_bytes() == b'terminal ready'
            ws.send_bytes(b'exit\n')
            assert ws.receive()['type'] == 'websocket.close'
    with SessionLocal() as db:
        assert db.scalar(select(TerminalTicket)).ended_at is not None
        assert list(db.scalars(select(AuditEvent.action).where(AuditEvent.action.like('terminal.%')))) == ['terminal.start', 'terminal.end']

def test_real_ssh_bridge_and_host_mismatch():
    from app.ssh import bridge
    from app.credentials import SSHCredential
    class Server(asyncssh.SSHServer):
        def begin_auth(self, username): return False
    class Socket:
        def __init__(self): self.messages = []; self.ready = asyncio.Event()
        async def receive(self):
            await self.ready.wait()
            return {'type': 'websocket.disconnect'}
        async def send_bytes(self, data):
            self.messages.append(data)
            self.ready.set()
    async def run():
        key = asyncssh.generate_private_key('ssh-ed25519')
        async def process(session):
            session.stdout.write(b'hello from SSH\r\n')
            await session.stdin.read()
        async with asyncssh.listen('127.0.0.1', 0, server_factory=Server, rdns_lookup=False, gss_host='localhost', server_host_keys=[key], process_factory=process, encoding=None) as server:
            vm = SimpleNamespace(ip_address='127.0.0.1', port=server.get_port(), username='test',
                credential_ref='test', host_key_pem=key.export_public_key().decode(),
                host_key_type=key.get_algorithm(), host_key_fingerprint=key.get_fingerprint())
            async def credential(_, ref): return SSHCredential([], [])
            async def check(): return True
            with patch('app.ssh.OpenBaoStaticKeyProvider.get', credential):
                socket = Socket()
                await asyncio.wait_for(bridge(socket, vm, check), 10)
                assert b'hello from SSH' in b''.join(socket.messages)
                wrong = asyncssh.generate_private_key('ssh-ed25519')
                vm.host_key_pem = wrong.export_public_key().decode()
                vm.host_key_fingerprint = wrong.get_fingerprint()
                with pytest.raises(asyncssh.HostKeyNotVerifiable):
                    await asyncio.wait_for(bridge(Socket(), vm, check), 10)
    asyncio.run(run())

def test_host_mismatch_is_audited(client, vm):
    ticket = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    async def reject(*args): raise asyncssh.HostKeyNotVerifiable('mismatch')
    with patch('app.main.bridge', reject):
        with client.websocket_connect(f'/ws/terminal?ticket={ticket}', headers={'origin': settings.public_origin}) as ws:
            assert ws.receive_json()['message'] == 'Host key verification failed'
            assert ws.receive()['type'] == 'websocket.close'
    with SessionLocal() as db:
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == 'terminal.end')).outcome == 'host_key_rejected'

def test_ticket_consumption_is_atomic(client, vm):
    from concurrent.futures import ThreadPoolExecutor
    ticket = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    with ThreadPoolExecutor(max_workers=6) as pool:
        admitted = list(pool.map(reserve_ticket, [ticket] * 6))
    assert sum(item is not None for item in admitted) == 1


def test_console_permissions_and_response_secrecy(client, vm):
    inventory = client.get('/api/admin/vms').json()
    assert inventory['total'] == 1
    assert inventory['items'][0]['credential_ref'] == 'test-key'
    users = client.get('/api/admin/users').json()
    assert users['total'] == 2
    assert 'password_hash' not in str(users)
    assert client.get('/api/admin/overview').json()['active_machines'] == 1
    assert client.get('/api/admin/vms?q=not-present').json()['total'] == 0
    assert client.get('/api/admin/vms?q=test&limit=1').json()['total'] == 1
    assert client.get('/api/admin/vms?offset=1').json()['items'] == []
    login(client, 'alice')
    for path in ('overview', 'vms', 'users', 'access', 'audit', 'sessions'):
        assert client.get('/api/admin/' + path).status_code == 403
    assert client.patch('/api/admin/vms/' + str(vm), headers=HEADERS, json={'is_active': False}).status_code == 403
    assert client.patch('/api/admin/users/1', headers=HEADERS, json={'is_active': False}).status_code == 403


def test_machine_lifecycle_and_pin_rotation(client, vm):
    assert client.patch(f'/api/admin/vms/{vm}', headers=HEADERS, json={'hostname': 'production-02', 'environment': 'production'}).status_code == 200
    assert client.get('/api/admin/vms?q=production').json()['items'][0]['id'] == vm
    assert client.patch(f'/api/admin/vms/{vm}', headers=HEADERS, json={'hostname': None}).status_code == 422
    assert client.patch(f'/api/admin/vms/{vm}', headers=HEADERS, json={'host_key_fingerprint': 'SHA256:invalid'}).status_code == 422
    key = asyncssh.generate_private_key('ssh-ed25519')
    pin = {'host_key_pem': key.export_public_key().decode(), 'host_key_fingerprint': 'SHA256:invalid'}
    assert client.patch(f'/api/admin/vms/{vm}', headers=HEADERS, json=pin).status_code == 422
    pin['host_key_fingerprint'] = key.get_fingerprint()
    assert client.patch(f'/api/admin/vms/{vm}', headers=HEADERS, json=pin).status_code == 200
    assert client.patch(f'/api/admin/vms/{vm}', headers=HEADERS, json={'is_active': False}).status_code == 200
    assert client.get('/api/vms').json() == []
    assert client.get('/api/admin/vms?status=disabled').json()['total'] == 1
    assert client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).status_code == 403
    assert client.patch(f'/api/admin/vms/{vm}', headers=HEADERS, json={'is_active': True}).status_code == 200
    assert client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).status_code == 200


def test_user_disable_revokes_sessions_and_protects_admin(client):
    login(client, 'alice')
    old_cookie = client.cookies.get('securegate_session')
    login(client)
    assert client.patch('/api/admin/users/1', headers=HEADERS, json={'is_active': False}).status_code == 409
    assert client.patch('/api/admin/users/2', headers=HEADERS, json={'is_active': False}).status_code == 200
    with TestClient(app, base_url=settings.public_origin) as old:
        old.cookies.set('securegate_session', old_cookie)
        assert old.get('/api/auth/me').status_code == 401
    assert client.post('/api/auth/login', headers=HEADERS, json={'username': 'alice', 'password': 'correct-password'}).status_code == 401
    assert client.patch('/api/admin/users/2', headers=HEADERS, json={'is_active': True}).status_code == 200
    with TestClient(app, base_url=settings.public_origin) as old:
        old.cookies.set('securegate_session', old_cookie)
        assert old.get('/api/auth/me').status_code == 401
    login(client, 'alice')


def test_assignment_and_audit_console(client, vm):
    assert client.put(f'/api/admin/vms/{vm}/access/2', headers=HEADERS).status_code == 204
    data = client.get('/api/admin/access?q=alice').json()
    assert data['total'] == 1
    assert data['items'][0]['hostname'] == 'test-vm'
    assert client.get('/api/admin/access?q=missing').json()['total'] == 0
    events = client.get('/api/admin/audit?q=access.grant').json()
    assert events['total'] == 1
    assert events['items'][0]['details']['target_user_id'] == 2
    assert client.delete(f'/api/admin/vms/{vm}/access/2', headers=HEADERS).status_code == 204
    assert client.get('/api/admin/access').json()['total'] == 0
    assert client.get('/api/admin/audit?outcome=other').json()['total'] == 0


def test_admin_termination_is_seen_by_live_bridge(client, vm):
    token = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    async def controlled_bridge(ws, machine, check):
        await ws.send_bytes(b'ready')
        await ws.receive_bytes()
        assert not await check()
        await ws.send_bytes(b'access ended')
    with patch('app.main.bridge', controlled_bridge):
        with client.websocket_connect(f'/ws/terminal?ticket={token}', headers={'origin': settings.public_origin}) as ws:
            assert ws.receive_bytes() == b'ready'
            sessions = client.get('/api/admin/sessions').json()
            assert sessions['total'] == 1
            session = sessions['items'][0]
            assert session['status'] == 'active'
            assert client.get('/api/admin/overview').json()['active_sessions'] == 1
            assert client.post(f'/api/admin/sessions/{session["id"]}/terminate', headers=HEADERS).status_code == 204
            ws.send_bytes(b'check')
            assert ws.receive_bytes() == b'access ended'
            assert ws.receive()['type'] == 'websocket.close'
    assert client.get('/api/admin/sessions').json()['items'][0]['status'] == 'ended'
    assert client.get('/api/admin/overview').json()['active_sessions'] == 0
    assert client.get('/api/admin/audit?q=terminal.terminate').json()['total'] == 1


@pytest.fixture
def factor_clock(monkeypatch):
    from cryptography.fernet import Fernet
    from app import mfa
    monkeypatch.setattr(settings, 'mfa_encryption_key', Fernet.generate_key().decode())
    clock = [2_000_000]
    monkeypatch.setattr(mfa, 'current_counter', lambda: clock[0])
    return clock


def enable_mfa(client, clock):
    import pyotp
    response = client.post('/api/account/mfa/setup', headers=HEADERS, json={'password': 'correct-password'})
    assert response.status_code == 200, response.text
    enrollment = response.json()
    code = pyotp.TOTP(enrollment['secret']).at(clock[0] * 30)
    response = client.post('/api/account/mfa/confirm', headers=HEADERS, json={'code': code})
    assert response.status_code == 200, response.text
    return enrollment, response.json()['recovery_codes']


def create_group(client, name='Operations'):
    response = client.post('/api/admin/groups', headers=HEADERS, json={'name': name, 'description': 'Test team'})
    assert response.status_code == 201, response.text
    return response.json()['id']


def test_groups_union_permissions_and_recheck(client, vm):
    group = create_group(client)
    assert client.put(f'/api/admin/groups/{group}/members/2', headers=HEADERS).status_code == 204
    assert client.put(f'/api/admin/groups/{group}/machines/{vm}', headers=HEADERS).status_code == 204
    login(client, 'alice')
    assert len(client.get('/api/vms').json()) == 1
    token = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    login(client)
    assert client.delete(f'/api/admin/groups/{group}/members/2', headers=HEADERS).status_code == 204
    assert reserve_ticket(token) is None
    login(client, 'alice')
    assert client.get('/api/vms').json() == []
    assert client.get('/api/admin/groups').status_code == 403
    assert client.put(f'/api/admin/groups/{group}/members/2', headers=HEADERS).status_code == 403
    login(client)
    client.put(f'/api/admin/vms/{vm}/access/2', headers=HEADERS)
    client.put(f'/api/admin/groups/{group}/members/2', headers=HEADERS)
    client.put(f'/api/admin/groups/{group}', headers=HEADERS, json={'name': 'Operations', 'is_active': False})
    login(client, 'alice')
    assert len(client.get('/api/vms').json()) == 1  # Direct grant survives a disabled group.


def test_environment_grants_cover_future_vms_and_disable(client, vm):
    client.patch(f'/api/admin/vms/{vm}', headers=HEADERS, json={'environment': 'production'})
    group = create_group(client)
    client.put(f'/api/admin/groups/{group}/members/2', headers=HEADERS)
    client.put(f'/api/admin/groups/{group}/environments', headers=HEADERS, json={'environment': 'staging'})
    login(client, 'alice')
    assert client.get('/api/vms').json() == []
    login(client)
    client.put(f'/api/admin/groups/{group}/environments', headers=HEADERS, json={'environment': 'production'})
    with SessionLocal() as db:
        machine = db.get(VM, vm)
        future = VM(hostname='future-prod', ip_address='127.0.0.2', port=22, username='test', environment='production',
                    credential_ref='test-key', host_key_type=machine.host_key_type, host_key_pem=machine.host_key_pem,
                    host_key_fingerprint=machine.host_key_fingerprint)
        db.add(future); db.commit()
    assert client.get(f'/api/admin/groups/{group}').json()['environments'] == ['production', 'staging']
    assert client.get('/api/admin/groups?q=Operations').json()['items'][0]['members'] == 1
    login(client, 'alice')
    assert len(client.get('/api/vms').json()) == 2
    login(client)
    client.request('DELETE', f'/api/admin/groups/{group}/environments', headers=HEADERS, json={'environment': 'production'})
    login(client, 'alice')
    assert client.get('/api/vms').json() == []
    login(client)
    assert client.post('/api/admin/groups', headers=HEADERS, json={'name': 'Operations'}).status_code == 409


def test_group_membership_revocation_reaches_active_bridge(client, vm):
    group = create_group(client)
    client.put(f'/api/admin/groups/{group}/members/2', headers=HEADERS)
    client.put(f'/api/admin/groups/{group}/machines/{vm}', headers=HEADERS)
    login(client, 'alice')
    token = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    async def controlled(ws, machine, check):
        assert await check()
        await ws.send_bytes(b'ready')
        await ws.receive_bytes()
        assert not await check()
    with patch('app.main.bridge', controlled):
        with client.websocket_connect(f'/ws/terminal?ticket={token}', headers={'origin': settings.public_origin}) as ws:
            assert ws.receive_bytes() == b'ready'
            with TestClient(app, base_url=settings.public_origin) as owner:
                login(owner)
                owner.delete(f'/api/admin/groups/{group}/members/2', headers=HEADERS)
            ws.send_bytes(b'check')
            assert ws.receive()['type'] == 'websocket.close'


def test_mfa_challenge_encryption_replay_and_recovery(client, factor_clock):
    import pyotp
    from app.models import UserMFA, MFARecovery
    from cryptography.fernet import Fernet
    login(client)
    enrollment, codes = enable_mfa(client, factor_clock)
    assert enrollment['qr_data_url'].startswith('data:image/svg+xml;base64,')
    with SessionLocal() as db:
        factor = db.get(UserMFA, 1)
        assert factor.secret_encrypted != enrollment['secret']
        assert Fernet(settings.mfa_encryption_key.encode()).decrypt(factor.secret_encrypted.encode()).decode() == enrollment['secret']
        assert all(row.code_hash not in codes for row in db.scalars(select(MFARecovery)))
    status = client.get('/api/account/security').json()
    assert status['mfa_enabled'] and status['recovery_codes_remaining'] == 10
    assert 'secret' not in status
    with TestClient(app, base_url=settings.public_origin) as fresh:
        body = {'username': 'admin', 'password': 'correct-password'}
        assert fresh.post('/api/auth/login', headers=HEADERS, json=body).json() == {'mfa_required': True}
        assert fresh.get('/api/auth/me').status_code == 401
        old = pyotp.TOTP(enrollment['secret']).at(factor_clock[0] * 30)
        assert fresh.post('/api/auth/login', headers=HEADERS, json={**body, 'otp': old}).status_code == 401
        factor_clock[0] += 1
        otp = pyotp.TOTP(enrollment['secret']).at(factor_clock[0] * 30)
        assert fresh.post('/api/auth/login', headers=HEADERS, json={**body, 'otp': otp}).status_code == 200
        assert fresh.post('/api/auth/login', headers=HEADERS, json={**body, 'otp': otp}).status_code == 401
        assert fresh.post('/api/auth/login', headers=HEADERS, json={**body, 'otp': codes[0]}).status_code == 200
        assert fresh.post('/api/auth/login', headers=HEADERS, json={**body, 'otp': codes[0]}).status_code == 401
    assert client.get('/api/account/security').json()['recovery_codes_remaining'] == 9


def test_mfa_recovery_rotation_and_disable(client, factor_clock):
    from app.models import UserMFA, MFARecovery
    login(client)
    _, codes = enable_mfa(client, factor_clock)
    response = client.post('/api/account/mfa/recovery-codes', headers=HEADERS, json={'password': 'correct-password', 'code': codes[0]})
    assert response.status_code == 200
    replacement = response.json()['recovery_codes']
    assert len(replacement) == 10 and set(replacement).isdisjoint(codes)
    assert client.post('/api/account/mfa/disable', headers=HEADERS, json={'password': 'correct-password', 'code': codes[1]}).status_code == 403
    assert client.post('/api/account/mfa/disable', headers=HEADERS, json={'password': 'correct-password', 'code': replacement[0]}).status_code == 204
    with SessionLocal() as db:
        assert db.get(UserMFA, 1) is None
        assert list(db.scalars(select(MFARecovery))) == []
    login(client)


def test_mfa_enrollment_expiry_and_missing_encryption_key(client, factor_clock, monkeypatch):
    import pyotp
    from app.models import UserMFA
    login(client)
    setup = client.post('/api/account/mfa/setup', headers=HEADERS, json={'password': 'correct-password'}).json()
    with SessionLocal() as db:
        db.get(UserMFA, 1).pending_at = now() - timedelta(minutes=11); db.commit()
    code = pyotp.TOTP(setup['secret']).at(factor_clock[0] * 30)
    assert client.post('/api/account/mfa/confirm', headers=HEADERS, json={'code': code}).status_code == 409
    monkeypatch.setattr(settings, 'mfa_encryption_key', '')
    assert client.post('/api/account/mfa/setup', headers=HEADERS, json={'password': 'correct-password'}).status_code == 503
    assert client.get('/api/account/security').json()['mfa_available'] is False


def test_mfa_counter_is_atomic_under_concurrent_login(client, factor_clock):
    import pyotp
    from concurrent.futures import ThreadPoolExecutor
    login(client)
    enrollment, _ = enable_mfa(client, factor_clock)
    factor_clock[0] += 1
    code = pyotp.TOTP(enrollment['secret']).at(factor_clock[0] * 30)
    def attempt(_):
        with TestClient(app, base_url=settings.public_origin) as fresh:
            return fresh.post('/api/auth/login', headers=HEADERS, json={'username': 'admin', 'password': 'correct-password', 'otp': code}).status_code
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, range(2))) == [200, 401]


def test_password_rotation_revokes_other_sessions_and_owns_sessions(client):
    login(client)
    original = client.cookies.get('securegate_session')
    with TestClient(app, base_url=settings.public_origin) as other:
        login(other)
        response = client.post('/api/account/password', headers=HEADERS,
                               json={'password': 'correct-password', 'new_password': 'a-new-test-password'})
        assert response.status_code == 204
        assert client.cookies.get('securegate_session') != original
        assert client.get('/api/auth/me').status_code == 200
        assert other.get('/api/auth/me').status_code == 401
    assert client.get('/api/account/sessions').json()['total'] == 1
    with TestClient(app, base_url=settings.public_origin) as fresh:
        fresh.cookies.set('securegate_session', original)
        assert fresh.get('/api/auth/me').status_code == 401
        login(fresh, 'alice')
        session_id = client.get('/api/account/sessions').json()['items'][0]['id']
        assert fresh.delete(f'/api/account/sessions/{session_id}', headers=HEADERS).status_code == 404


def test_security_reauthentication_has_per_account_rate_limit(client):
    login(client)
    for _ in range(10):
        assert client.post('/api/account/mfa/setup', headers=HEADERS, json={'password': 'wrong'}).status_code == 403
    assert client.post('/api/account/mfa/setup', headers=HEADERS, json={'password': 'wrong'}).status_code == 429


def test_mfa_enable_revokes_previous_sessions_and_requires_proof_for_password(client, factor_clock):
    login(client)
    with TestClient(app, base_url=settings.public_origin) as other:
        login(other)
        _, codes = enable_mfa(client, factor_clock)
        assert other.get('/api/auth/me').status_code == 401
    assert client.post('/api/account/password', headers=HEADERS,
        json={'password': 'correct-password', 'new_password': 'a-new-test-password'}).status_code == 403
    assert client.post('/api/account/password', headers=HEADERS,
        json={'password': 'correct-password', 'new_password': 'a-new-test-password', 'code': codes[0]}).status_code == 204
    assert client.get('/api/auth/me').status_code == 200


def test_operator_mfa_reset_revokes_every_session(client, factor_clock, monkeypatch):
    from app.cli import main
    from app.models import UserMFA
    login(client)
    enable_mfa(client, factor_clock)
    monkeypatch.setattr('sys.argv', ['securegate', 'reset-mfa', '--username', 'admin'])
    main()
    assert client.get('/api/auth/me').status_code == 401
    with SessionLocal() as db:
        assert db.get(UserMFA, 1) is None
    login(client)


def test_concurrent_mfa_login_and_security_action(client, factor_clock, monkeypatch):
    import pyotp
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from app import mfa
    login(client)
    enrollment, codes = enable_mfa(client, factor_clock)
    factor_clock[0] += 1
    code = pyotp.TOTP(enrollment['secret']).at(factor_clock[0] * 30)
    original = mfa.throttle
    barrier = threading.Barrier(2)
    def synchronized(db, user_id):
        barrier.wait(timeout=10)
        return original(db, user_id)
    monkeypatch.setattr(mfa, 'throttle', synchronized)
    def login_attempt():
        with TestClient(app, base_url=settings.public_origin) as fresh:
            return fresh.post('/api/auth/login', headers=HEADERS, json={'username':'admin','password':'correct-password','otp':code}).status_code
    def security_action():
        return client.post('/api/account/mfa/recovery-codes', headers=HEADERS, json={'password':'correct-password','code':codes[0]}).status_code
    with ThreadPoolExecutor(max_workers=2) as pool:
        first=pool.submit(login_attempt);second=pool.submit(security_action)
        assert first.result(timeout=20) == 200
        assert second.result(timeout=20) == 200


@pytest.fixture
def recording_settings(monkeypatch, tmp_path):
    from cryptography.fernet import Fernet
    monkeypatch.setattr(settings, 'recording_enabled', True)
    monkeypatch.setattr(settings, 'recording_encryption_key', Fernet.generate_key().decode())
    monkeypatch.setattr(settings, 'recording_dir', str(tmp_path / 'recordings'))
    monkeypatch.setattr(settings, 'recording_max_bytes', 16384)
    monkeypatch.setattr(settings, 'recording_total_bytes', 131072)
    monkeypatch.setattr(settings, 'recording_max_events', 100)


def recording_ticket(client, vm):
    token = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    reservation = reserve_ticket(token)
    assert reservation
    return reservation[0]


def save_test_recording(client, vm, output=b'hello recorded terminal\r\n'):
    from app.recording_store import Recorder
    ticket_id = recording_ticket(client, vm)
    async def save():
        recorder = Recorder(ticket_id)
        await recorder.start()
        await recorder.output(output)
        await recorder.resize(120, 35)
        await recorder.finish('success')
    asyncio.run(save())
    with SessionLocal() as db:
        db.get(TerminalTicket, ticket_id).ended_at = now(); db.commit()
    return ticket_id


def test_recording_encrypted_roundtrip_audit_and_permissions(client, vm, recording_settings):
    import base64
    from app.models import SessionRecording
    from app.recording_store import path_for
    ticket_id = save_test_recording(client, vm, b'PRIVATE-TERMINAL-OUTPUT\r\n\x1b[31mred\x1b[0m')
    with SessionLocal() as db:
        row = db.get(SessionRecording, ticket_id)
        path = path_for(row.file_key)
        assert b'PRIVATE-TERMINAL-OUTPUT' not in path.read_bytes()
        assert path.stat().st_mode & 0o777 == 0o600
        assert row.status == 'ready' and row.event_count == 2
    response = client.get(f'/api/admin/recordings/{ticket_id}')
    assert response.status_code == 200, response.text
    data = response.json()
    assert base64.b64decode(data['events'][0][2]).startswith(b'PRIVATE-TERMINAL-OUTPUT')
    assert data['events'][1][1:] == ['r', [120, 35]]
    assert data['duration'] >= data['events'][-1][0]
    assert data['recorded'] == 'terminal-output-and-resizes'
    assert 'no-store' in response.headers['cache-control']
    download = client.get(f'/api/admin/recordings/{ticket_id}/download')
    assert download.status_code == 200 and 'attachment' in download.headers['content-disposition']
    assert client.get('/api/admin/sessions').json()['items'][0]['recording_status'] == 'ready'
    assert client.get('/api/admin/audit?q=recording.view').json()['total'] == 1
    assert client.get('/api/admin/audit?q=recording.download').json()['total'] == 1
    login(client, 'alice')
    for suffix in ('', '/download'):
        assert client.get(f'/api/admin/recordings/{ticket_id}{suffix}').status_code == 403
    assert client.delete(f'/api/admin/recordings/{ticket_id}', headers=HEADERS).status_code == 403


def test_recording_rejects_tampered_ciphertext_and_wrong_key(client, vm, recording_settings, monkeypatch):
    from app.models import SessionRecording
    from app.recording_store import path_for
    from cryptography.fernet import Fernet
    ticket_id = save_test_recording(client, vm)
    original_key = settings.recording_encryption_key
    monkeypatch.setattr(settings, 'recording_encryption_key', Fernet.generate_key().decode())
    assert client.get(f'/api/admin/recordings/{ticket_id}').status_code == 409
    monkeypatch.setattr(settings, 'recording_encryption_key', original_key)
    with SessionLocal() as db:
        path = path_for(db.get(SessionRecording, ticket_id).file_key)
        raw = path.read_bytes()
        path.write_bytes(raw[:-20])
    assert client.get(f'/api/admin/recordings/{ticket_id}').status_code == 409


def test_recording_quota_reservations_and_size_limit(client, vm, recording_settings, monkeypatch):
    from app.recording_store import Recorder, RecordingUnavailable, RecordingLimit
    monkeypatch.setattr(settings, 'recording_total_bytes', 16384)
    first_id = recording_ticket(client, vm)
    second_id = recording_ticket(client, vm)
    async def check():
        first = Recorder(first_id)
        await first.start()
        with pytest.raises(RecordingUnavailable):
            await Recorder(second_id).start()
        with pytest.raises(RecordingLimit):
            await first.output(b'X' * 20000)
        await first.finish('recording_limit')
    asyncio.run(check())
    response = client.get(f'/api/admin/recordings/{first_id}')
    assert response.status_code == 200
    assert response.json()['status'] == 'truncated' and response.json()['partial']


def test_recording_delete_and_expiration_preserve_audit_metadata(client, vm, recording_settings):
    from app.models import SessionRecording
    from app.recording_store import path_for, cleanup
    ticket_id = save_test_recording(client, vm)
    with SessionLocal() as db:
        path = path_for(db.get(SessionRecording, ticket_id).file_key)
    assert client.delete(f'/api/admin/recordings/{ticket_id}', headers=HEADERS).status_code == 204
    assert not path.exists()
    assert client.get(f'/api/admin/recordings/{ticket_id}').status_code == 410
    assert client.get('/api/admin/audit?q=recording.delete').json()['total'] == 1
    second = save_test_recording(client, vm)
    with SessionLocal() as db:
        row = db.get(SessionRecording, second)
        row.expires_at = now() - timedelta(seconds=1)
        expired_path = path_for(row.file_key)
        db.commit()
    assert client.get(f'/api/admin/recordings/{second}').status_code == 410
    cleanup()
    assert not expired_path.exists()
    with SessionLocal() as db:
        assert db.get(SessionRecording, second).status == 'expired'
        assert db.get(TerminalTicket, second) is not None


def test_recording_event_sequence_prevents_reorder_even_with_changed_digest(client, vm, recording_settings):
    import hashlib
    from app.models import SessionRecording
    from app.recording_store import path_for
    ticket_id = save_test_recording(client, vm)
    with SessionLocal() as db:
        row = db.get(SessionRecording, ticket_id)
        path = path_for(row.file_key)
        lines = path.read_bytes().splitlines(keepends=True)
        lines[1], lines[2] = lines[2], lines[1]
        raw = b''.join(lines)
        path.write_bytes(raw)
        row.sha256 = hashlib.sha256(raw).hexdigest()
        db.commit()
    assert client.get(f'/api/admin/recordings/{ticket_id}').status_code == 409


def test_recording_crash_metadata_and_orphan_cleanup(client, vm, recording_settings):
    import os, time
    from app.models import SessionRecording
    from app.recording_store import Recorder, path_for, directory, cleanup
    ticket_id = recording_ticket(client, vm)
    async def crash():
        recorder = Recorder(ticket_id)
        await recorder.start(); await recorder.output(b'partial output')
        recorder.file.close()  # Simulate process exit without finalization.
    asyncio.run(crash())
    with SessionLocal() as db:
        db.get(TerminalTicket, ticket_id).lease_until = now() - timedelta(minutes=3)
        db.commit()
    orphan = directory() / ('a' * 32 + '.sgrec')
    orphan.write_bytes(b'orphan ciphertext')
    os.utime(orphan, (time.time() - 7200, time.time() - 7200))
    cleanup()
    assert not orphan.exists()
    with SessionLocal() as db:
        row = db.get(SessionRecording, ticket_id)
        assert row.status == 'interrupted' and row.reserved_bytes == settings.recording_max_bytes
    response = client.get(f'/api/admin/recordings/{ticket_id}')
    assert response.status_code == 200 and response.json()['partial']


def test_recording_io_failure_fails_closed_and_keeps_cleanup(client, vm, recording_settings):
    from app.recording_store import Recorder, RecordingUnavailable
    from app.models import SessionRecording
    ticket_id = recording_ticket(client, vm)
    async def fail():
        recorder = Recorder(ticket_id)
        await recorder.start()
        with patch.object(recorder, '_write', side_effect=OSError('simulated disk failure')):
            with pytest.raises(RecordingUnavailable):
                await recorder.output(b'cannot persist')
        await recorder.finish('recording_failed')
        assert recorder.file is None
    asyncio.run(fail())
    with SessionLocal() as db:
        assert db.get(SessionRecording, ticket_id).status == 'failed'
    assert client.get(f'/api/admin/recordings/{ticket_id}').status_code == 409


def test_real_ssh_output_and_resizes_are_recorded_but_raw_input_is_not(client, vm, recording_settings):
    import base64
    from app.ssh import bridge
    from app.credentials import SSHCredential
    from app.recording_store import Recorder
    ticket_id = recording_ticket(client, vm)
    connections = set()
    class Server(asyncssh.SSHServer):
        def connection_made(self, conn): self.conn=conn;connections.add(conn)
        def connection_lost(self, exc): connections.discard(self.conn)
        def begin_auth(self, username): return False
    class Socket:
        def __init__(self): self.ready=asyncio.Event();self.count=0;self.recording_announced=False
        async def receive(self):
            self.count+=1
            if self.count==1:return {'type':'websocket.receive','text':'{"type":"resize","cols":80,"rows":24}'}
            if self.count==2:return {'type':'websocket.receive','bytes':b'RAW-INPUT-ONLY-NOT-STORED\n'}
            await self.ready.wait()
            return {'type':'websocket.disconnect'}
        async def send_json(self, data):self.recording_announced=data.get('type')=='recording'
        async def send_bytes(self, data):self.ready.set()
    async def run():
        key=asyncssh.generate_private_key('ssh-ed25519')
        async def process(session):
            session.stdout.write(b'\x1b[32mRECORDED-SSH\x1b[0m\r\n')
            while True:
                try:
                    await session.stdin.read()
                    break
                except asyncssh.TerminalSizeChanged:
                    continue
        async with asyncssh.listen('127.0.0.1',0,server_factory=Server,rdns_lookup=False,gss_host='localhost',
                                   server_host_keys=[key],process_factory=process,line_editor=False,encoding=None) as server:
            machine=SimpleNamespace(ip_address='127.0.0.1',port=server.get_port(),username='test',credential_ref='test',
                host_key_pem=key.export_public_key().decode(),host_key_type=key.get_algorithm(),host_key_fingerprint=key.get_fingerprint())
            async def credential(_, ref):return SSHCredential([],[])
            async def check():return True
            recorder=Recorder(ticket_id);socket=Socket()
            with patch('app.ssh.OpenBaoStaticKeyProvider.get',credential):
                await asyncio.wait_for(bridge(socket,machine,check,recorder),10)
            await recorder.finish('success')
            assert socket.recording_announced
            await asyncio.sleep(0.05)
            assert not connections
    asyncio.run(run())
    data=client.get(f'/api/admin/recordings/{ticket_id}').json()
    captured=b''.join(base64.b64decode(event[2]) for event in data['events'] if event[1]=='o')
    assert b'RECORDED-SSH' in captured and b'RAW-INPUT-ONLY-NOT-STORED' not in captured
    assert any(event[1:] == ['r',[80,24]] for event in data['events'])


def test_recording_missing_key_does_not_open_a_file(client, vm, recording_settings, monkeypatch):
    from app.recording_store import Recorder, RecordingUnavailable
    from app.models import SessionRecording
    ticket_id=recording_ticket(client,vm)
    monkeypatch.setattr(settings,'recording_encryption_key','')
    with pytest.raises(RecordingUnavailable):asyncio.run(Recorder(ticket_id).start())
    with SessionLocal() as db:assert db.get(SessionRecording,ticket_id) is None


def test_storage_quota_is_atomic_across_concurrent_sessions(client, vm, recording_settings, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from app.recording_store import Recorder, RecordingUnavailable
    monkeypatch.setattr(settings,'recording_total_bytes',settings.recording_max_bytes)
    tickets=[recording_ticket(client,vm),recording_ticket(client,vm)]
    barrier=__import__('threading').Barrier(2)
    def attempt(ticket):
        recorder=Recorder(ticket)
        barrier.wait(timeout=10)
        try:asyncio.run(recorder.start());return recorder
        except RecordingUnavailable:return None
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(attempt,tickets))
    assert sum(item is not None for item in results)==1
    for item in results:
        if item:asyncio.run(item.finish('success'))


def test_cancelled_output_finishes_disk_write_before_finalization(client, vm, recording_settings):
    import threading, base64
    from app.recording_store import Recorder
    ticket_id=recording_ticket(client,vm)
    async def run():
        recorder=Recorder(ticket_id);await recorder.start()
        entered=threading.Event();release=threading.Event()
        original=recorder._append
        def slow(kind,data):
            entered.set();assert release.wait(timeout=5);return original(kind,data)
        with patch.object(recorder,'_append',slow):
            writing=asyncio.create_task(recorder.output(b'final output before disconnect'))
            await asyncio.to_thread(entered.wait,2)
            writing.cancel()
            finishing=asyncio.create_task(recorder.finish('success'))
            await asyncio.sleep(.05)
            assert not finishing.done()
            release.set()
            with pytest.raises(asyncio.CancelledError):await writing
            await finishing
    asyncio.run(run())
    data=client.get(f'/api/admin/recordings/{ticket_id}').json()
    assert base64.b64decode(data['events'][0][2])==b'final output before disconnect'

# Windows access shares authentication, assignments, tickets and recording storage.
@pytest.fixture
def windows_vm(client, monkeypatch):
    monkeypatch.setattr(settings, 'rdp_enabled', True)
    login(client)
    response = client.post('/api/admin/vms', headers=HEADERS, json={
        'hostname': 'windows-test', 'protocol': 'rdp', 'ip_address': '192.0.2.25',
        'username': 'Administrator', 'environment': 'test', 'credential_ref': 'windows-test',
        'rdp_cert_fingerprint': 'ab' * 32})
    assert response.status_code == 201, response.text
    return response.json()['id']


def test_windows_registration_and_identity_validation(client, windows_vm):
    data = client.get('/api/admin/vms').json()['items'][0]
    assert data['protocol'] == 'rdp' and data['port'] == 3389
    assert data['rdp_cert_fingerprint'] == ':'.join(['AB'] * 32)
    assert data['host_key_pem'] == '' and 'password' not in data
    assert client.patch(f'/api/admin/vms/{windows_vm}', headers=HEADERS,
        json={'rdp_cert_fingerprint': 'cd' * 32, 'rdp_domain': 'EXAMPLE'}).status_code == 200
    for body in ({'rdp_cert_fingerprint': 'ab' * 20}, {'rdp_cert_fingerprint': ''},
                 {'protocol': 'ssh'}, {'password': 'must-never-be-accepted'}):
        assert client.patch(f'/api/admin/vms/{windows_vm}', headers=HEADERS, json=body).status_code in {409, 422}
    body = {'hostname': 'bad', 'protocol': 'rdp', 'ip_address': '192.0.2.26', 'username': 'Administrator',
            'environment': 'test', 'credential_ref': 'test', 'rdp_cert_fingerprint': 'ab' * 20}
    assert client.post('/api/admin/vms', headers=HEADERS, json=body).status_code == 422
    body['rdp_cert_fingerprint'] = 'ab' * 32
    body['host_key_pem'] = 'ssh-ed25519 pretend-key'
    assert client.post('/api/admin/vms', headers=HEADERS, json=body).status_code == 422
    login(client, 'alice')
    assert client.get('/api/vms').json() == []
    assert client.post('/api/admin/vms', headers=HEADERS, json=body).status_code == 403


def test_windows_group_tickets_and_protocol_binding(client, vm, windows_vm, monkeypatch):
    assert client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': windows_vm}).status_code == 409
    assert client.post('/api/desktop/tickets', headers=HEADERS, json={'vm_id': vm}).status_code == 409
    group = create_group(client)
    client.put(f'/api/admin/groups/{group}/members/2', headers=HEADERS)
    client.put(f'/api/admin/groups/{group}/machines/{windows_vm}', headers=HEADERS)
    login(client, 'alice')
    machines = client.get('/api/vms').json()
    assert len(machines) == 1 and machines[0]['protocol'] == 'rdp'
    assert 'credential_ref' not in machines[0] and 'rdp_cert_fingerprint' not in machines[0]
    token = client.post('/api/desktop/tickets', headers=HEADERS, json={'vm_id': windows_vm}).json()['ticket']
    assert reserve_ticket(token) is None  # Wrong protocol does not consume the ticket.
    assert reserve_ticket(token, 'rdp')
    assert reserve_ticket(token, 'rdp') is None
    token = client.post('/api/desktop/tickets', headers=HEADERS, json={'vm_id': windows_vm}).json()['ticket']
    login(client)
    client.delete(f'/api/admin/groups/{group}/members/2', headers=HEADERS)
    assert reserve_ticket(token, 'rdp') is None
    monkeypatch.setattr(settings, 'rdp_enabled', False)
    assert client.post('/api/desktop/tickets', headers=HEADERS, json={'vm_id': windows_vm}).status_code == 503
    assert client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).status_code == 200


def test_windows_websocket_origin_dispatch_and_revocation(client, windows_vm):
    from starlette.websockets import WebSocketDisconnect
    from app.rdp import instruction
    token = client.post('/api/desktop/tickets', headers=HEADERS, json={'vm_id': windows_vm}).json()['ticket']
    for headers in ({'origin': 'https://evil.example', 'sec-websocket-protocol': 'guacamole'},
                    {'origin': settings.public_origin}):
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect('/ws/desktop?ticket=' + token, headers=headers): pass
    async def fake_bridge(ws, machine, check):
        assert machine.protocol == 'rdp' and await check()
        await ws.send_text(instruction('size', 0, 1280, 720))
        await ws.receive_text()
        assert not await check()
    with patch('app.main.rdp_bridge', fake_bridge):
        with client.websocket_connect('/ws/desktop?ticket=' + token, headers={'origin': settings.public_origin}, subprotocols=['guacamole']) as socket:
            assert '1280' in socket.receive_text()
            sid = client.get('/api/admin/sessions').json()['items'][0]
            assert sid['protocol'] == 'rdp'
            assert client.post(f'/api/admin/sessions/{sid["id"]}/terminate', headers=HEADERS).status_code == 204
            socket.send_text(instruction('nop'))
            assert socket.receive()['type'] == 'websocket.close'
    assert reserve_ticket(token, 'rdp') is None
    assert client.get('/api/admin/sessions').json()['items'][0]['status'] == 'ended'


def test_guacamole_parser_and_client_instruction_boundary():
    from app.rdp import Parser, instruction, input_event
    text = instruction('test', 'value,with;delimiters', 'café😀')
    parser = Parser()
    output = []
    for char in text: output.extend(parser.feed(char))
    assert output == [['test', 'value,with;delimiters', 'café😀']]
    for message in ['-1.x;', '99999999.x;', '3.foo:', 'x.foo;', '١.foo;']:
        with pytest.raises(ValueError): Parser().feed(message)
    with pytest.raises(ValueError): Parser(16).feed('a' * 17)
    for event in (['connect', 'password'], ['select', 'rdp'], ['argv', '1', 'password'],
                  ['clipboard', '1', 'text/plain'], ['file', '1'], ['size', '9000', '2000'],
                  ['mouse', '-1', '2', '0'], ['key', '12', '2'], ['sync', 'not-a-number']):
        with pytest.raises(ValueError): input_event(event)
    assert input_event(['mouse', '10', '20', '1'])
    assert input_event(['key', '65535', '1'])
    assert not input_event(['', 'ping', '123456'])
    assert not input_event(['size', '1280', '720'])


def test_real_guacd_transport_keeps_handshake_private(monkeypatch):
    from app.rdp import bridge, Reader, instruction
    from app.credentials import RDPCredential
    secret = 'isolated-RDP-test-secret'
    async def run():
        received = []; server_errors = []; acknowledged = asyncio.Event(); closed = asyncio.Event()
        async def server(reader, writer):
            try:
                protocol = Reader(reader)
                assert await protocol.read() == ['select', 'rdp']
                names = ['VERSION_1_5_0', 'hostname', 'port', 'username', 'password', 'domain', 'security',
                         'ignore-cert', 'cert-tofu', 'cert-fingerprints', 'disable-copy', 'disable-paste', 'enable-drive', 'color-depth']
                writer.write(instruction('args', *names).encode()); await writer.drain()
                while True:
                    item = await protocol.read()
                    if item[0] == 'connect': break
                options = dict(zip(names, item[1:]))
                assert options['password'] == secret and options['username'] == 'Administrator'
                assert options['hostname'] == '192.0.2.25' and options['port'] == '3389'
                assert options['security'] == 'nla' and options['ignore-cert'] == options['cert-tofu'] == 'false'
                assert options['cert-fingerprints'] == 'sha256:' + ':'.join(['AB'] * 32)
                assert options['disable-copy'] == options['disable-paste'] == 'true' and options['enable-drive'] == 'false'
                assert options['color-depth'] == '32'
                writer.write((instruction('ready', 'PRIVATE-GUACD-CONNECTION-ID') + instruction('size', 0, 1280, 720) + instruction('sync', 123)).encode())
                await writer.drain()
                received.append(await protocol.read()); acknowledged.set()
                assert await reader.read() == b''
            except Exception as error:
                server_errors.append(error)
            finally:
                writer.close(); await writer.wait_closed(); closed.set()
        class Socket:
            def __init__(self): self.sent = []; self.display = asyncio.Event(); self.once = False
            async def send_text(self, data):
                self.sent.append(data)
                if 'size' in data: self.display.set()
            async def receive(self):
                await self.display.wait()
                if self.once:
                    await acknowledged.wait()
                    return {'type': 'websocket.disconnect'}
                self.once = True
                return {'type': 'websocket.receive', 'text': instruction('key', 65535, 1)}
        class Recording:
            def __init__(self): self.sent = []; self.started = False
            async def start(self): self.started = True
            async def output(self, data): self.sent.append(data)
        async def credential(_, reference):
            assert reference == 'windows-test'
            return RDPCredential(secret)
        async def allowed(): return True
        vm = SimpleNamespace(ip_address='192.0.2.25', port=3389, username='Administrator', rdp_domain='EXAMPLE',
                             credential_ref='windows-test', rdp_cert_fingerprint='ab' * 32)
        async with await asyncio.start_server(server, '127.0.0.1', 0) as daemon:
            monkeypatch.setattr(settings, 'rdp_enabled', True)
            monkeypatch.setattr(settings, 'guacd_host', '127.0.0.1')
            monkeypatch.setattr(settings, 'guacd_port', daemon.sockets[0].getsockname()[1])
            socket = Socket(); recording = Recording()
            with patch('app.rdp.OpenBaoRDPProvider.get', credential):
                await asyncio.wait_for(bridge(socket, vm, allowed, recording), 10)
            await asyncio.wait_for(closed.wait(), 3)
            assert not server_errors, server_errors
            assert received == [['key', '65535', '1']]
            assert recording.started and b'size' in b''.join(recording.sent)
            assert secret not in ''.join(socket.sent) and 'PRIVATE-GUACD-CONNECTION-ID' not in ''.join(socket.sent)
            assert secret.encode() not in b''.join(recording.sent)
    asyncio.run(run())


def test_windows_recordings_and_error_messages_do_not_leak(client, windows_vm, recording_settings):
    from app.rdp import instruction, RDPRejected
    secret = 'never-forward-password-in-upstream-error'
    token = client.post('/api/desktop/tickets', headers=HEADERS, json={'vm_id': windows_vm}).json()['ticket']
    async def record(ws, machine, check, recorder):
        await recorder.start()
        await recorder.output(instruction('size', 0, 1280, 720).encode())
        await ws.send_text(instruction('sync', 100))
        await ws.receive_text()
        raise RDPRejected(secret)
    with patch('app.main.rdp_bridge', record):
        with client.websocket_connect('/ws/desktop?ticket=' + token, headers={'origin': settings.public_origin}, subprotocols=['guacamole']) as socket:
            assert 'sync' in socket.receive_text()
            socket.send_text(instruction('key', 65535, 1))
            message = socket.receive_text()
            assert 'error' in message and secret not in message
            assert socket.receive()['type'] == 'websocket.close'
    sid = client.get('/api/admin/sessions').json()['items'][0]['id']
    data = client.get(f'/api/admin/recordings/{sid}').json()
    assert data['protocol'] == 'rdp' and data['recorded'] == 'desktop-display'
    assert data['width'] == 1280 and data['height'] == 720
    assert len(data['events']) == 1 and secret not in str(data)
    assert secret not in client.get('/api/admin/audit').text
    login(client, 'alice')
    assert client.get(f'/api/admin/recordings/{sid}').status_code == 403


def test_rdp_vault_path_validation_and_token_revocation(monkeypatch):
    import httpx
    from app.credentials import OpenBaoRDPProvider
    calls = []; failed = [False]
    def route(request):
        calls.append(request.url.path)
        if request.url.path.endswith('/login'): return httpx.Response(200, json={'auth': {'client_token': 'test-only-token'}})
        if request.method == 'GET':
            assert request.headers['X-Vault-Token'] == 'test-only-token'
            return httpx.Response(403 if failed[0] else 200, json={'data': {'data': {'password': 'test-only-password'}}})
        return httpx.Response(204)
    original = httpx.AsyncClient
    def client(**kwargs): return original(**kwargs, transport=httpx.MockTransport(route))
    async def run():
        with patch('app.credentials.httpx.AsyncClient', client):
            credential = await OpenBaoRDPProvider().get('windows-test')
            assert credential.password == 'test-only-password' and 'test-only-password' not in repr(credential)
            assert '/v1/secret/data/securegate/rdp/windows-test' in calls
            assert calls[-1] == '/v1/auth/token/revoke-self'
            failed[0] = True
            with pytest.raises(httpx.HTTPStatusError): await OpenBaoRDPProvider().get('windows-test')
            assert calls[-1] == '/v1/auth/token/revoke-self'
    asyncio.run(run())


def test_windows_handshake_rejects_daemon_without_certificate_pinning(monkeypatch):
    from app.rdp import bridge, Reader, instruction, RDPRejected
    from app.credentials import RDPCredential
    async def run():
        transmitted = []; finished = asyncio.Event()
        async def server(reader, writer):
            assert await Reader(reader).read() == ['select', 'rdp']
            writer.write(instruction('args', 'hostname', 'username', 'password').encode())
            await writer.drain()
            transmitted.append(await reader.read())
            writer.close(); await writer.wait_closed(); finished.set()
        class Socket:
            async def send_text(self, data): raise AssertionError('Unsupported daemon must not reach browser')
        async def credential(_, ref): return RDPCredential('never-send-this')
        async def allowed(): return True
        machine = SimpleNamespace(credential_ref='test')
        async with await asyncio.start_server(server, '127.0.0.1', 0) as daemon:
            monkeypatch.setattr(settings, 'rdp_enabled', True)
            monkeypatch.setattr(settings, 'guacd_host', '127.0.0.1')
            monkeypatch.setattr(settings, 'guacd_port', daemon.sockets[0].getsockname()[1])
            with patch('app.rdp.OpenBaoRDPProvider.get', credential), pytest.raises(RDPRejected):
                await bridge(Socket(), machine, allowed)
            await asyncio.wait_for(finished.wait(), 3)
            assert transmitted == [b'']
    asyncio.run(run())


def test_windows_recording_failure_closes_connection(client, windows_vm, recording_settings, monkeypatch):
    monkeypatch.setattr(settings, 'recording_total_bytes', 1)
    async def record(ws, machine, check, recorder):
        await recorder.start()
        raise AssertionError('Full storage must close before desktop output')
    token = client.post('/api/desktop/tickets', headers=HEADERS, json={'vm_id': windows_vm}).json()['ticket']
    with patch('app.main.rdp_bridge', record):
        with client.websocket_connect('/ws/desktop?ticket=' + token, headers={'origin': settings.public_origin}, subprotocols=['guacamole']) as socket:
            assert 'Session recording is unavailable' in socket.receive_text()
            assert socket.receive()['type'] == 'websocket.close'
    assert client.get('/api/admin/audit?q=terminal.end').json()['items'][0]['outcome'] == 'recording_failed'


def test_windows_migration_preserves_existing_ssh_records(client, vm):
    token = client.post('/api/terminal/tickets', headers=HEADERS, json={'vm_id': vm}).json()['ticket']
    config = Config(str(Path(__file__).resolve().parents[1] / 'alembic.ini'))
    config.set_main_option('script_location', str(Path(__file__).resolve().parents[1] / 'migrations'))
    with SessionLocal() as db:
        saved = db.get(VM, vm)
        pin = saved.host_key_fingerprint
        credential_ref = saved.credential_ref
    command.downgrade(config, '0003')
    command.upgrade(config, 'head')
    with SessionLocal() as db:
        restored = db.get(VM, vm)
        assert restored.protocol == 'ssh' and restored.host_key_fingerprint == pin and restored.credential_ref == credential_ref
        assert db.scalar(select(TerminalTicket).where(TerminalTicket.token_hash == digest(token))).protocol == 'ssh'
    assert reserve_ticket(token)
