from .models import AuditEvent


def audit(db, action, user_id=None, vm_id=None, session_id=None, ip="", outcome="success", details=None):
    db.add(AuditEvent(action=action, actor_user_id=user_id, target_vm_id=vm_id,
                      session_id=session_id, source_ip=ip, outcome=outcome, details=details or {}))
