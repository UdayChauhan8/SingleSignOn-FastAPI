import os
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from auth_service.db import SessionLocal
from auth_service.models import Product, User, UserProductAccess
from auth_service.security import hash_password, hash_token

UDAY_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")
RAHUL_ID = uuid.UUID("22222222-2222-2222-2222-222222222222")
AMIT_ID = uuid.UUID("33333333-3333-3333-3333-333333333333")

NOTES_PRODUCT_ID = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
BILLING_PRODUCT_ID = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")

DEMO_PASSWORD = os.getenv("DEMO_USER_PASSWORD", "DemoPass123!")

DEMO_USERS = [
    (UDAY_ID, "uday@example.com", "Uday", ("notes", "billing")),
    (RAHUL_ID, "rahul@example.com", "Rahul", ("notes",)),
    (AMIT_ID, "amit@example.com", "Amit", ("billing",)),
]


def seed_auth_data(db: Session) -> None:
    """Idempotently seed demo products, demo users, and product access rows."""
    notes_secret = os.getenv("NOTES_CLIENT_SECRET", "dev-notes-client-secret-change-in-prod")
    billing_secret = os.getenv("BILLING_CLIENT_SECRET", "dev-billing-client-secret-change-in-prod")

    product_specs = [
        {
            "id": NOTES_PRODUCT_ID,
            "slug": "notes",
            "name": "Notes",
            "client_id": "notes-client",
            "client_secret_hash": hash_token(notes_secret),
            "base_url": "http://notes.localhost:8001",
            "redirect_uris": ["http://notes.localhost:8001/callback"],
            "post_logout_redirect_uris": ["http://notes.localhost:8001/"],
            "backchannel_logout_uri": "http://notes:8001/backchannel-logout",
            "is_active": True,
        },
        {
            "id": BILLING_PRODUCT_ID,
            "slug": "billing",
            "name": "Billing",
            "client_id": "billing-client",
            "client_secret_hash": hash_token(billing_secret),
            "base_url": "http://billing.localhost:8002",
            "redirect_uris": ["http://billing.localhost:8002/callback"],
            "post_logout_redirect_uris": ["http://billing.localhost:8002/"],
            "backchannel_logout_uri": "http://billing:8002/backchannel-logout",
            "is_active": True,
        },
    ]

    products_by_slug: dict[str, Product] = {}
    for spec in product_specs:
        product = db.scalar(select(Product).where(Product.slug == spec["slug"]))
        if product is None:
            product = Product(**spec)
            db.add(product)
        else:
            product.name = spec["name"]
            product.client_id = spec["client_id"]
            product.client_secret_hash = spec["client_secret_hash"]
            product.base_url = spec["base_url"]
            product.redirect_uris = spec["redirect_uris"]
            product.post_logout_redirect_uris = spec["post_logout_redirect_uris"]
            product.backchannel_logout_uri = spec["backchannel_logout_uri"]
            product.is_active = spec["is_active"]
        products_by_slug[spec["slug"]] = product

    db.flush()

    for user_id, email, name, allowed_slugs in DEMO_USERS:
        normalized_email = email.lower()
        user = db.scalar(select(User).where(User.email == normalized_email))
        if user is None:
            user = User(
                id=user_id,
                email=normalized_email,
                name=name,
                password_hash=hash_password(DEMO_PASSWORD),
            )
            db.add(user)
            db.flush()

        for slug in allowed_slugs:
            product = products_by_slug[slug]
            existing = db.scalar(
                select(UserProductAccess).where(
                    UserProductAccess.user_id == user.id,
                    UserProductAccess.product_id == product.id,
                )
            )
            if existing is None:
                db.add(UserProductAccess(user_id=user.id, product_id=product.id))

    db.commit()


def main() -> None:
    with SessionLocal() as db:
        seed_auth_data(db)
    print("Auth seed complete.")


if __name__ == "__main__":
    main()
