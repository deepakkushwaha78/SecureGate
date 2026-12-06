import argparse
import getpass
from sqlalchemy import select, delete, update
from .db import SessionLocal, now
from .models import User, UserMFA, MFARecovery, AuthSession
from .security import hasher
from .audit import audit


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["create-admin", "reset-mfa"])
    parser.add_argument("--username", required=True)
    parser.add_argument("--email")
    args = parser.parse_args()
    if args.command == "reset-mfa":
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.username == args.username).with_for_update())
            if not user:
                parser.error("User not found")
            db.execute(delete(MFARecovery).where(MFARecovery.user_id == user.id))
            db.execute(delete(UserMFA).where(UserMFA.user_id == user.id))
            db.execute(update(AuthSession).where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None)).values(revoked_at=now()))
            audit(db, "mfa.reset", ip="local-cli", details={"target_user_id": user.id})
            db.commit()
        print("MFA reset and all browser sessions revoked. Enroll again after signing in.")
        return
    if not args.email:
        parser.error("--email is required for create-admin")
    password = getpass.getpass("Password (12+ characters): ")
    if len(password) < 12 or password != getpass.getpass("Confirm password: "):
        parser.error("Passwords must match and contain at least 12 characters")
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.username == args.username)):
            parser.error("Username already exists")
        db.add(User(username=args.username, email=args.email, password_hash=hasher.hash(password), role="admin"))
        db.commit()
    print("Administrator created")

if __name__ == "__main__":
    main()
