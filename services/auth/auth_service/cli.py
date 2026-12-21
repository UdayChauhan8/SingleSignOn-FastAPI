import argparse
import sys

from auth_service.config import get_settings
from auth_service.db import SessionLocal
from auth_service.services.auth import (
    AuthError,
    cleanup_expired_records,
    grant_product_access,
    list_user_access,
    register_user,
    revoke_product_access,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Auth Service Admin CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    create_p = sub.add_parser("create-user", help="Create a new user")
    create_p.add_argument("--email", required=True)
    create_p.add_argument("--name", required=True)
    create_p.add_argument("--password", required=True)

    grant_p = sub.add_parser("grant", help="Grant user access to a product")
    grant_p.add_argument("--email", required=True)
    grant_p.add_argument("--product", required=True, help="Product slug (e.g. notes, billing)")

    revoke_p = sub.add_parser("revoke", help="Revoke user access to a product")
    revoke_p.add_argument("--email", required=True)
    revoke_p.add_argument("--product", required=True, help="Product slug (e.g. notes, billing)")

    list_p = sub.add_parser("list-access", help="List products a user can access")
    list_p.add_argument("--email", required=True)

    sub.add_parser("cleanup-expired", help="Delete expired sessions, codes, and old attempts")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = get_settings()

    try:
        with SessionLocal() as db:
            if args.command == "create-user":
                user = register_user(
                    db,
                    email=args.email,
                    name=args.name,
                    password=args.password,
                    min_password_length=settings.min_password_length,
                )
                print(f"Created user {user.email} ({user.id})")
            elif args.command == "grant":
                grant_product_access(db, email=args.email, product_slug=args.product)
                print(f"Granted {args.product} to {args.email}")
            elif args.command == "revoke":
                removed = revoke_product_access(db, email=args.email, product_slug=args.product)
                print(f"Revoked {args.product} from {args.email} (removed={removed})")
            elif args.command == "list-access":
                slugs = list_user_access(db, email=args.email)
                print(f"{args.email}: {', '.join(slugs) if slugs else '(none)'}")
            elif args.command == "cleanup-expired":
                counts = cleanup_expired_records(db)
                print(f"Cleaned up: {counts}")
        return 0
    except AuthError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
