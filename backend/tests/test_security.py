
"""JWT authentication security tests."""

from datetime import timedelta

from jose import jwt

from app.core.config import get_settings
from app.core.security import create_access_token
from app.db.models import User


def test_valid_jwt_is_accepted(client):
    token = create_access_token({"sub": "1", "role": "user"})

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert response.json()["id"] == 1


def test_expired_jwt_is_rejected(client):
    token = create_access_token(
        {"sub": "1", "role": "user"},
        expires_delta=timedelta(seconds=-1),
    )

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_malformed_jwt_is_rejected(client):
    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer invalid.token.value"},
    )

    assert response.status_code == 401


def test_jwt_without_exp_claim_is_rejected(client):
    settings = get_settings()

    token = jwt.encode(
        {"sub": "1", "role": "user"},
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_jwt_without_sub_claim_is_rejected(client):
    token = create_access_token({"role": "user"})

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_inactive_user_cannot_access_protected_endpoint(
    client, test_db_session
):
    user = test_db_session.query(User).filter(User.id == 1).first()

    assert user is not None

    token = create_access_token({
        "sub": str(user.id),
        "role": user.role.value,
    })

    user.is_active = False
    test_db_session.commit()

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Authentication required."
