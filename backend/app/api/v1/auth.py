
"""Authentication endpoints: register, login, and profile."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.auth_protection import login_attempt_protector
from app.core.rate_limit import enforce_rate_limit
from app.core.security import (
    DUMMY_PASSWORD_HASH,
    can_safely_rehash_password,
    create_access_token,
    get_current_user,
    hash_password,
    needs_password_rehash,
    verify_password,
)
from app.db.database import get_db
from app.db.models import User, UserRole
from app.schemas.auth import (
    TokenResponse,
    UserLoginRequest,
    UserOut,
    UserRegisterRequest,
)
from app.services.report_service import write_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit("auth_register", "20/minute"))],
)
def register(
    payload: UserRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    # Check both identifiers before returning a generic conflict response.
    email_exists = (
        db.query(User)
        .filter(User.email == payload.email)
        .first()
        is not None
    )

    username_exists = (
        db.query(User)
        .filter(User.username == payload.username)
        .first()
        is not None
    )

    if email_exists or username_exists:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Unable to create an account with the provided details.",
        )

    user = User(
        email=payload.email,
        username=payload.username,
        hashed_password=hash_password(payload.password),
        role=UserRole.USER,
    )

    db.add(user)
    db.flush()

    write_audit_log(
        db,
        user_id=user.id,
        action="auth.register",
        entity_type="user",
        entity_id=str(user.id),
        ip_address=request.client.host if request.client else None,
    )

    db.commit()
    db.refresh(user)

    token = create_access_token(
        {"sub": str(user.id), "role": user.role.value}
    )

    return TokenResponse(
        access_token=token,
        user=UserOut.model_validate(user),
    )


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(enforce_rate_limit("auth_login", "30/minute"))],
)
def login(
    payload: UserLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    # 1. Atomically reserve an account-level login attempt.
    reservation = login_attempt_protector.check_allowed(payload.email)

    # None = abandoned/infrastructure failure.
    # False = invalid credentials.
    # True = successful authentication.
    attempt_outcome = None

    try:
        # 2. Retrieve user.
        user = (
            db.query(User)
            .filter(User.email == payload.email)
            .first()
        )

        # 3. Unknown accounts still perform password verification.
        if user is None:
            verify_password(
                payload.password,
                DUMMY_PASSWORD_HASH,
            )

            attempt_outcome = False

            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )

        # 4. Verify the actual account password.
        password_valid = verify_password(
            payload.password,
            user.hashed_password,
        )

        # Incorrect passwords and disabled accounts receive
        # exactly the same authentication response.
        if not password_valid or not user.is_active:
            attempt_outcome = False

            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )

        # 5. Upgrade legacy bcrypt or outdated Argon2 hashes.
        # Only migrate when the complete submitted password was verified.
        if (
            needs_password_rehash(user.hashed_password)
            and can_safely_rehash_password(
                payload.password,
                user.hashed_password,
            )
        ):
            user.hashed_password = hash_password(payload.password)

        # 6. Record successful login.
        write_audit_log(
            db,
            user_id=user.id,
            action="auth.login",
            entity_type="user",
            entity_id=str(user.id),
            ip_address=request.client.host if request.client else None,
        )

        db.commit()

        # 7. Generate access token.
        token = create_access_token(
            {"sub": str(user.id), "role": user.role.value}
        )

        response = TokenResponse(
            access_token=token,
            user=UserOut.model_validate(user),
        )

        attempt_outcome = True
        return response

    finally:
        # 8. Always release the reservation.
        login_attempt_protector.finish_attempt(
            reservation,
            attempt_outcome,
        )


@router.get("/me", response_model=UserOut)
def get_profile(current_user: User = Depends(get_current_user)):
    return UserOut.model_validate(current_user)
