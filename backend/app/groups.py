from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy import select, func, delete
from sqlalchemy.exc import IntegrityError
from .audit import audit
from .db import get_db
from .models import Group, GroupMember, GroupVMAccess, GroupEnvironmentAccess, User, VM
from .security import admin

router = APIRouter(prefix="/api/admin", dependencies=[Depends(admin)])

class GroupInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9 _.-]*$")
    description: str = Field(default="", max_length=512)
    is_active: bool = True


def group_view(group):
    return {name: getattr(group, name) for name in ("id", "name", "description", "is_active", "created_at")}


def get_group(db, group_id):
    group = db.get(Group, group_id)
    if not group:
        raise HTTPException(404, "Group not found")
    return group


def change_log(db, request, actor, group_id, action, details=None, vm_id=None):
    audit(db, action, actor, vm_id, ip=request.client.host if request.client else "",
          details={"group_id": group_id, **(details or {})})
    db.commit()


@router.get("/groups")
def groups(q: str = Query("", max_length=100), offset: int = Query(0, ge=0), limit: int = Query(15, ge=1, le=200), db=Depends(get_db)):
    query = select(Group)
    if q:
        query = query.where(Group.name.icontains(q, autoescape=True))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    results = []
    for group in db.scalars(query.order_by(Group.name, Group.id).offset(offset).limit(limit)):
        item = group_view(group)
        for key, model in (("members", GroupMember), ("machines", GroupVMAccess), ("environments", GroupEnvironmentAccess)):
            item[key] = db.scalar(select(func.count()).select_from(model).where(model.group_id == group.id))
        results.append(item)
    return {"items": results, "total": total}


@router.post("/groups", status_code=201)
def create(body: GroupInput, request: Request, who=Depends(admin), db=Depends(get_db)):
    group = Group(**body.model_dump(), created_by=who[0].id)
    db.add(group)
    try:
        db.flush()
        change_log(db, request, who[0].id, group.id, "group.create")
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "A group with this name already exists")
    return group_view(group)


@router.put("/groups/{group_id}")
def edit(group_id: int, body: GroupInput, request: Request, who=Depends(admin), db=Depends(get_db)):
    group = get_group(db, group_id)
    for key, value in body.model_dump().items():
        setattr(group, key, value)
    try:
        change_log(db, request, who[0].id, group_id, "group.update", {"is_active": body.is_active})
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "A group with this name already exists")
    return group_view(group)


@router.get("/groups/{group_id}")
def details(group_id: int, db=Depends(get_db)):
    group = get_group(db, group_id)
    return {**group_view(group),
        "members": [{"id": user.id, "username": user.username, "email": user.email, "is_active": user.is_active}
                    for user in db.scalars(select(User).join(GroupMember, GroupMember.user_id == User.id).where(GroupMember.group_id == group_id).order_by(User.username))],
        "machines": [{"id": vm.id, "hostname": vm.hostname, "environment": vm.environment, "is_active": vm.is_active}
                    for vm in db.scalars(select(VM).join(GroupVMAccess, GroupVMAccess.vm_id == VM.id).where(GroupVMAccess.group_id == group_id).order_by(VM.hostname))],
        "environments": list(db.scalars(select(GroupEnvironmentAccess.environment).where(GroupEnvironmentAccess.group_id == group_id).order_by(GroupEnvironmentAccess.environment)))}


@router.put("/groups/{group_id}/members/{user_id}", status_code=204)
def add_member(group_id: int, user_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    get_group(db, group_id)
    if not db.get(User, user_id):
        raise HTTPException(404, "User not found")
    db.merge(GroupMember(group_id=group_id, user_id=user_id, added_by=who[0].id))
    change_log(db, request, who[0].id, group_id, "group.member.add", {"target_user_id": user_id})


@router.delete("/groups/{group_id}/members/{user_id}", status_code=204)
def remove_member(group_id: int, user_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    get_group(db, group_id)
    db.execute(delete(GroupMember).where(GroupMember.group_id == group_id, GroupMember.user_id == user_id))
    change_log(db, request, who[0].id, group_id, "group.member.remove", {"target_user_id": user_id})


@router.put("/groups/{group_id}/machines/{vm_id}", status_code=204)
def grant_vm(group_id: int, vm_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    get_group(db, group_id)
    if not db.get(VM, vm_id):
        raise HTTPException(404, "Machine not found")
    db.merge(GroupVMAccess(group_id=group_id, vm_id=vm_id, granted_by=who[0].id))
    change_log(db, request, who[0].id, group_id, "group.machine.grant", vm_id=vm_id)


@router.delete("/groups/{group_id}/machines/{vm_id}", status_code=204)
def revoke_vm(group_id: int, vm_id: int, request: Request, who=Depends(admin), db=Depends(get_db)):
    get_group(db, group_id)
    db.execute(delete(GroupVMAccess).where(GroupVMAccess.group_id == group_id, GroupVMAccess.vm_id == vm_id))
    change_log(db, request, who[0].id, group_id, "group.machine.revoke", vm_id=vm_id)


class EnvironmentInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    environment: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")

@router.get("/environments")
def environments(db=Depends(get_db)):
    return sorted(set(db.scalars(select(VM.environment))) | {"development", "staging", "production"})

@router.put("/groups/{group_id}/environments", status_code=204)
def grant_environment(group_id: int, body: EnvironmentInput, request: Request, who=Depends(admin), db=Depends(get_db)):
    get_group(db, group_id)
    db.merge(GroupEnvironmentAccess(group_id=group_id, environment=body.environment, granted_by=who[0].id))
    change_log(db, request, who[0].id, group_id, "group.environment.grant", {"environment": body.environment})

@router.delete("/groups/{group_id}/environments", status_code=204)
def revoke_environment(group_id: int, body: EnvironmentInput, request: Request, who=Depends(admin), db=Depends(get_db)):
    get_group(db, group_id)
    db.execute(delete(GroupEnvironmentAccess).where(GroupEnvironmentAccess.group_id == group_id, GroupEnvironmentAccess.environment == body.environment))
    change_log(db, request, who[0].id, group_id, "group.environment.revoke", {"environment": body.environment})
