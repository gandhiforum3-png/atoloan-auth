"""
Create Atoloan staff accounts and their invite links (auth plan step 5c). The first staff
member has to come from here: after that, staff add each other on the admin site.

    python scripts/create_staff.py --email ana@atoloans.com --name "Ana Ruiz"
    python scripts/create_staff.py --csv admins.csv     # columns: email,name (header row)

The CSV is what dealer-hub's legacy-admin export prints: today's is_admin dealer users,
who become staff. An email that's already a staff member is skipped. Each new staff
member's invite link (single use, STAFF_INVITE_HOURS) is printed, and emailed too when
SES_FROM_EMAIL is set. Uses this service's own database settings (PG* / DATABASE_URL).
"""
import argparse
import asyncio
import csv
import re
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def read_people(args) -> list[tuple[str, str]]:
    if args.csv:
        with open(args.csv, newline="", encoding="utf-8") as f:
            rows = [(r.get("email") or "", r.get("name") or "") for r in csv.DictReader(f)]
    else:
        rows = [(args.email or "", args.name or "")]
    people = []
    for email, name in rows:
        email, name = email.strip().lower(), name.strip()
        if not _EMAIL.match(email):
            raise SystemExit(f"not an email address: {email!r}")
        people.append((email, name or email.split("@")[0]))
    return people


async def create(people: list[tuple[str, str]], created_by: str = "script") -> list[tuple[str, str, str | None]]:
    """(email, staff_id or "exists", invite link or None) for each person."""
    from app.core.config import get_settings
    from app.db import get_engine
    from app.integrations.email import send_staff_invite
    from app.services import staff as staff_service

    settings = get_settings()
    out = []
    for email, name in people:
        try:
            async with get_engine().begin() as conn:
                member = await staff_service.create_staff(conn, email=email, name=name, created_by=created_by)
                token = await staff_service.issue_invite(conn, member["staff_id"])
        except staff_service.StaffExists:
            out.append((email, "exists", None))
            continue
        link = f"{settings.public_url.rstrip('/')}/staff/invite/{token}"
        if settings.ses_from_email:
            await asyncio.to_thread(send_staff_invite, email, name, link, settings.staff_invite_hours)
        out.append((email, member["staff_id"], link))
    return out


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--email")
    source.add_argument("--csv")
    parser.add_argument("--name")
    args = parser.parse_args(argv)
    if args.email and not args.name:
        parser.error("--name is required with --email")
    for email, staff_id, link in asyncio.run(create(read_people(args))):
        if link is None:
            print(f"{email}: already a staff member, skipped")
        else:
            print(f"{email}: {staff_id}  invite: {link}")


if __name__ == "__main__":
    main()
