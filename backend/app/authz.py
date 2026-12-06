"""One authorization expression for inventory, ticket admission and active terminals."""
from sqlalchemy import exists, select, or_
from .models import VM, VMAccess, Group, GroupMember, GroupVMAccess, GroupEnvironmentAccess


def access_condition(user_id):
    direct = exists(select(VMAccess.user_id).where(VMAccess.user_id == user_id, VMAccess.vm_id == VM.id))
    group_machine = exists(select(GroupMember.user_id).select_from(GroupMember)
        .join(Group, Group.id == GroupMember.group_id)
        .join(GroupVMAccess, GroupVMAccess.group_id == Group.id)
        .where(GroupMember.user_id == user_id, Group.is_active.is_(True), GroupVMAccess.vm_id == VM.id))
    group_environment = exists(select(GroupMember.user_id).select_from(GroupMember)
        .join(Group, Group.id == GroupMember.group_id)
        .join(GroupEnvironmentAccess, GroupEnvironmentAccess.group_id == Group.id)
        .where(GroupMember.user_id == user_id, Group.is_active.is_(True), GroupEnvironmentAccess.environment == VM.environment))
    return or_(direct, group_machine, group_environment)
