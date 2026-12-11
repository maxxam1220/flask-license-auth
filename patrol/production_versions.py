"""Revision checks shared by manufacturing scans and history maintenance."""
from sqlalchemy import select, update

from models import User, db


def employee_revision(user_id):
    return db.session.execute(select(User.production_revision).where(User.id == user_id)).scalar_one()


def bump_employee_revision(user_id):
    db.session.execute(update(User).where(User.id == user_id).values(
        production_revision=User.production_revision + 1))


def run_revision(run):
    return f"{run.id}:{run.version}"
