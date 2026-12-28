"""Explicit local account setup. No public registration or embedded passwords."""
import argparse
import getpass
import os
from .db import Child, Policy, User
from .security import password_hash
from .server import create_app


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--username", default="parent")
    p.add_argument("--password-env", help="Read password from this environment variable (otherwise prompt)")
    p.add_argument("--role", choices=["parent", "admin"], default="parent")
    p.add_argument("--demo", action="store_true", help="Create demonstration children An and Bình")
    args = p.parse_args()
    password = os.environ.get(args.password_env, "") if args.password_env else getpass.getpass("Parent password (10+ characters): ")
    hashed = password_hash(password)
    ctx = create_app().state.ctx
    with ctx.db.session() as db:
        if db.query(User).filter_by(username=args.username).first():
            raise SystemExit("Username already exists; no data changed")
        parent = User(username=args.username, password=hashed, role=args.role)
        db.add(parent)
        db.flush()
        if args.demo:
            import json
            for name in ("An", "Bình"):
                child = Child(parent_id=parent.id, name=ctx.cipher.encrypt(name))
                db.add(child)
                db.flush()
                db.add(Policy(child_id=child.id, version=1, payload=json.dumps(ctx.default_policy())))
    print("Account created. Sign in with the username and password you supplied.")


if __name__ == "__main__":
    main()
