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
def database():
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
