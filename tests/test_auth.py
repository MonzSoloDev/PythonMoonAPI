from __future__ import annotations

import base64
import hashlib
import hmac
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest

from PythonMoonAPI.auth import (
    Argon2PasswordHasher,
    CookieSettings,
    CredentialService,
    CsrfProtector,
    JwtService,
    LoginRateLimiter,
    LoginState,
    OAuthAuthorizationState,
    OAuthClient,
    OAuthProviderConfig,
    OtpChallenge,
    OtpService,
    PasswordResetLink,
    PasswordResetRecord,
    PasswordResetService,
    RefreshTokenRecord,
    RefreshTokenService,
    ResetLinkConfig,
    Session,
    SessionManager,
    SigningKey,
    SigningKeyRing,
    WebAuthnChallenge,
    WebAuthnChallengeService,
    build_session_cookie,
    clear_session_cookie,
    validate_host_header,
)
from PythonMoonAPI.core.errors import AuthError, ConfigError, RateLimitError, ValidationMoonError


class FakeClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> datetime:
        self.now = self.now + timedelta(**kwargs)
        return self.now


class FakeSessionStore:
    def __init__(self) -> None:
        self.items: dict[str, Session] = {}

    def save(self, session: Session) -> None:
        self.items[session.session_id] = session

    def get(self, session_id: str) -> Session | None:
        return self.items.get(session_id)

    def delete(self, session_id: str) -> None:
        self.items.pop(session_id, None)


class FakeOtpStore:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], OtpChallenge] = {}

    def put(self, record: OtpChallenge) -> None:
        self.items[(record.subject, record.purpose)] = record

    def get(self, subject: str, purpose: str) -> OtpChallenge | None:
        return self.items.get((subject, purpose))

    def record_failure(
        self, subject: str, purpose: str, *, max_attempts: int
    ) -> OtpChallenge | None:
        key = (subject, purpose)
        current = self.items.get(key)
        if current is None:
            return None
        updated = replace(current, attempts=current.attempts + 1)
        if updated.attempts >= max_attempts:
            del self.items[key]
            return None
        self.items[key] = updated
        return updated

    def consume(self, subject: str, purpose: str, *, code_hash: str) -> bool:
        key = (subject, purpose)
        current = self.items.get(key)
        if current is None:
            return False
        if not hmac.compare_digest(current.code_hash, code_hash):
            return False
        del self.items[key]
        return True

    def delete(self, subject: str, purpose: str) -> None:
        self.items.pop((subject, purpose), None)


class FakeChallengeStore:
    def __init__(self) -> None:
        self.items: dict[str, WebAuthnChallenge] = {}

    def put(self, challenge: WebAuthnChallenge) -> None:
        self.items[challenge.challenge] = challenge

    def pop(self, challenge: str) -> WebAuthnChallenge | None:
        return self.items.pop(challenge, None)


class FakeRefreshStore:
    def __init__(self) -> None:
        self.items: dict[str, RefreshTokenRecord] = {}

    def save(self, record: RefreshTokenRecord) -> None:
        self.items[record.token_hash] = record

    def get(self, token_hash: str) -> RefreshTokenRecord | None:
        return self.items.get(token_hash)

    def mark_rotated(self, old_hash: str, new_record: RefreshTokenRecord) -> bool:
        old = self.items.get(old_hash)
        if old is None or old.revoked or old.replaced_by is not None:
            return False
        self.items[old_hash] = replace(old, replaced_by=new_record.token_hash)
        self.items[new_record.token_hash] = new_record
        return True

    def revoke_family(self, family_id: str, *, now: datetime) -> None:
        for key, record in list(self.items.items()):
            if record.family_id == family_id and not record.revoked:
                self.items[key] = replace(record, revoked=True, revoked_at=now)

    def revoke_token(self, token_hash: str, *, now: datetime) -> None:
        record = self.items.get(token_hash)
        if record is not None:
            self.items[token_hash] = replace(record, revoked=True, revoked_at=now)


class FakeLoginStore:
    def __init__(self) -> None:
        self.items: dict[str, LoginState] = {}

    def get(self, key: str) -> LoginState | None:
        return self.items.get(key)

    def put(self, key: str, state: LoginState) -> None:
        self.items[key] = state

    def delete(self, key: str) -> None:
        self.items.pop(key, None)


class FakeResetStore:
    def __init__(self) -> None:
        self.items: dict[str, PasswordResetRecord] = {}

    def save(self, record: PasswordResetRecord) -> None:
        self.items[record.token_hash] = record

    def consume(self, token_hash: str, *, now: datetime) -> PasswordResetRecord | None:
        record = self.items.get(token_hash)
        if record is None or record.used:
            return None
        self.items[token_hash] = replace(record, used=True, used_at=now)
        return record

    def delete_user(self, user_id: str) -> None:
        for key, record in list(self.items.items()):
            if record.user_id == user_id:
                del self.items[key]


class FakeOAuthStateStore:
    def __init__(self) -> None:
        self.items: dict[str, OAuthAuthorizationState] = {}

    def put(self, state: OAuthAuthorizationState) -> None:
        self.items[state.state] = state

    def pop(self, state: str) -> OAuthAuthorizationState | None:
        return self.items.pop(state, None)


def _low_cost_hasher() -> Argon2PasswordHasher:
    return Argon2PasswordHasher(time_cost=1, memory_cost=2048, parallelism=1)


# AUTH-01
def test_session_cookie_secure_defaults_and_clear() -> None:
    settings = CookieSettings(name="__Host-session", max_age=3600)
    header = build_session_cookie("token123", settings)
    assert "Secure" in header
    assert "HttpOnly" in header
    assert "SameSite=Lax" in header
    assert "Path=/" in header
    assert "Max-Age=3600" in header
    assert header.startswith("__Host-session=token123")

    strict = build_session_cookie("abc", CookieSettings(samesite="Strict"))
    assert "SameSite=Strict" in strict

    cleared = clear_session_cookie(settings)
    assert "Max-Age=0" in cleared
    assert "Expires=Thu, 01 Jan 1970 00:00:00 GMT" in cleared


def test_session_cookie_rejects_insecure_configuration() -> None:
    with pytest.raises(ConfigError):
        build_session_cookie("x", CookieSettings(secure=False))
    with pytest.raises(ConfigError):
        build_session_cookie("x", CookieSettings(httponly=False))
    with pytest.raises(ConfigError):
        build_session_cookie("x", CookieSettings(samesite="None", secure=False))
    with pytest.raises(ConfigError):
        build_session_cookie("x", CookieSettings(name="__Host-session", domain="example.com"))
    with pytest.raises(ConfigError):
        build_session_cookie("x", CookieSettings(name="bad;name"))
    with pytest.raises(ConfigError):
        build_session_cookie("x\r\nInjected: 1", CookieSettings())


def test_csrf_token_is_bound_to_session_and_verified_constant_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    original = hmac.compare_digest

    def tracked(a: str | bytes, b: str | bytes) -> bool:
        nonlocal calls
        calls += 1
        return original(a, b)

    monkeypatch.setattr(hmac, "compare_digest", tracked)

    protector = CsrfProtector(b"k" * 32)
    token = protector.issue("session-1")
    assert token != protector.issue("session-2")
    assert protector.verify("session-1", token)
    assert calls >= 1
    assert not protector.verify("session-2", token)
    assert not protector.verify("session-1", token[:-1] + ("A" if token[-1] != "A" else "B"))
    with pytest.raises(AuthError):
        protector.require("session-1", "invalid")
    with pytest.raises(AuthError):
        protector.require("session-1", None)
    with pytest.raises(ConfigError):
        CsrfProtector(b"short")


# AUTH-02
def test_session_rotation_after_login_prevents_fixation() -> None:
    clock = FakeClock()
    store = FakeSessionStore()
    manager = SessionManager(store, ttl=timedelta(hours=1), clock=clock)

    anonymous = manager.create_session()
    assert not anonymous.authenticated
    assert anonymous.user_id is None

    logged_in = manager.rotate_on_login(anonymous.session_id, "user-1")
    assert logged_in.session_id != anonymous.session_id
    assert len(logged_in.session_id) >= 32
    assert logged_in.authenticated
    assert logged_in.user_id == "user-1"
    assert store.get(anonymous.session_id) is None
    assert manager.validate(anonymous.session_id) is None
    assert manager.validate(logged_in.session_id) == logged_in

    second = manager.rotate_on_login(logged_in.session_id, "user-1")
    assert second.session_id != logged_in.session_id
    assert store.get(logged_in.session_id) is None
    assert manager.validate(second.session_id) == second

    manager.logout(second.session_id)
    assert manager.validate(second.session_id) is None


def test_expired_session_is_rejected_and_removed() -> None:
    clock = FakeClock()
    store = FakeSessionStore()
    manager = SessionManager(store, ttl=timedelta(minutes=5), clock=clock)
    session = manager.create_session("user-1", authenticated=True)
    clock.advance(minutes=5)
    assert manager.validate(session.session_id) is None
    assert session.session_id not in store.items


def test_session_manager_rejects_naive_clock_and_bad_ttl() -> None:
    with pytest.raises(ConfigError):
        SessionManager(FakeSessionStore(), ttl=timedelta(0))
    with pytest.raises(ConfigError):
        SessionManager(
            FakeSessionStore(),
            clock=lambda: datetime(2026, 1, 1, 12, 0),
        )


# AUTH-03
def test_credential_service_hashes_and_authenticates() -> None:
    service = CredentialService(_low_cost_hasher())
    stored = service.hash_password("correct horse battery staple")
    assert stored.startswith("$argon2id$")
    assert "correct horse" not in stored
    assert service.verify_password("correct horse battery staple", stored)
    assert not service.verify_password("wrong", stored)
    assert (
        service.authenticate(
            lambda name: stored if name == "alice" else None,
            "alice",
            "correct horse battery staple",
        )
        == "alice"
    )


def test_account_enumeration_uses_identical_error_and_dummy_verification() -> None:
    calls: list[str] = []
    base = _low_cost_hasher()

    class CountingHasher:
        def hash(self, password: str) -> str:
            return base.hash(password)

        def verify(self, password: str, password_hash: str) -> bool:
            calls.append(password_hash)
            return base.verify(password, password_hash)

    service = CredentialService(CountingHasher())  # type: ignore[arg-type]
    stored = service.hash_password("secret-password")

    calls.clear()
    with pytest.raises(AuthError) as missing_user:
        service.authenticate(lambda name: None, "nobody", "secret-password")
    assert len(calls) == 1
    assert calls[0] != stored
    assert calls[0].startswith("$argon2id$")

    calls.clear()
    with pytest.raises(AuthError) as wrong_password:
        service.authenticate(lambda name: stored if name == "alice" else None, "alice", "nope")
    assert len(calls) == 1
    assert calls[0] == stored
    assert str(missing_user.value) == str(wrong_password.value)
    assert missing_user.value.code == wrong_password.value.code


def test_login_timing_does_not_leak_user_existence() -> None:
    service = CredentialService(_low_cost_hasher())
    stored = service.hash_password("the-real-password")

    def measure(lookup: Callable[[str], str | None], username: str, password: str) -> float:
        samples: list[float] = []
        for _ in range(3):
            start = time.perf_counter()
            with pytest.raises(AuthError):
                service.authenticate(lookup, username, password)
            samples.append(time.perf_counter() - start)
        return min(samples)

    lookup = lambda name: stored if name == "alice" else None  # noqa: E731
    unknown = measure(lookup, "nobody", "the-real-password")
    wrong = measure(lookup, "alice", "wrong-password")
    assert unknown > 0.0005
    assert wrong > 0.0005
    ratio = max(unknown, wrong) / min(unknown, wrong)
    assert ratio < 4.0, f"timing leak suspected: unknown={unknown:.4f}s wrong={wrong:.4f}s"


# AUTH-04
def test_otp_single_use_with_ttl_and_hashed_storage() -> None:
    clock = FakeClock()
    store = FakeOtpStore()
    service = OtpService(store, b"s" * 32, ttl=timedelta(minutes=5), clock=clock)

    code = service.issue("user-1", "mfa")
    assert len(code) == 6 and code.isdigit()
    stored = store.get("user-1", "mfa")
    assert stored is not None
    assert stored.code_hash != code
    assert code not in stored.code_hash
    assert stored.expires_at == clock.now + timedelta(minutes=5)

    service.verify("user-1", code, "mfa")
    assert store.get("user-1", "mfa") is None
    with pytest.raises(AuthError):
        service.verify("user-1", code, "mfa")


def test_otp_expiry_attempts_and_validation() -> None:
    clock = FakeClock()
    store = FakeOtpStore()
    service = OtpService(store, b"s" * 32, ttl=timedelta(minutes=5), max_attempts=3, clock=clock)

    code = service.issue("user-1")
    clock.advance(minutes=5)
    with pytest.raises(AuthError):
        service.verify("user-1", code)
    assert store.get("user-1", "mfa") is None

    fresh = service.issue("user-1")
    wrong = "000000" if fresh != "000000" else "111111"
    for _ in range(2):
        with pytest.raises(AuthError):
            service.verify("user-1", wrong)
        assert store.get("user-1", "mfa") is not None
    with pytest.raises(AuthError):
        service.verify("user-1", wrong)
    assert store.get("user-1", "mfa") is None
    with pytest.raises(AuthError):
        service.verify("user-1", fresh)

    with pytest.raises(ValidationMoonError):
        service.verify("user-1", "abc")
    with pytest.raises(ConfigError):
        OtpService(store, b"short")
    with pytest.raises(ConfigError):
        OtpService(store, b"s" * 32, code_length=4)
    with pytest.raises(ValidationMoonError):
        service.issue("")


# AUTH-05 / AUTH-10
def test_refresh_tokens_are_opaque_hashed_and_rotated() -> None:
    clock = FakeClock()
    store = FakeRefreshStore()
    service = RefreshTokenService(store, ttl=timedelta(days=7), clock=clock)

    first = service.issue("user-1")
    assert first.token not in store.items
    assert len(first.token) >= 43
    record = store.get(first.record.token_hash)
    assert record is not None
    assert record.token_hash == hashlib.sha256(first.token.encode("ascii")).hexdigest()
    assert record.family_id == first.record.family_id

    second = service.rotate(first.token)
    assert second.token != first.token
    assert second.record.family_id == first.record.family_id
    old = store.get(first.record.token_hash)
    assert old is not None and old.replaced_by == second.record.token_hash

    third = service.rotate(second.token)
    assert third.record.family_id == first.record.family_id
    assert third.token != second.token


def test_refresh_token_reuse_detection_revokes_entire_family() -> None:
    clock = FakeClock()
    store = FakeRefreshStore()
    service = RefreshTokenService(store, ttl=timedelta(days=7), clock=clock)
    first = service.issue("user-1")
    second = service.rotate(first.token)

    with pytest.raises(AuthError):
        service.rotate(first.token)

    with pytest.raises(AuthError):
        service.rotate(second.token)
    assert all(
        record.revoked
        for record in store.items.values()
        if record.family_id == first.record.family_id
    )


def test_refresh_token_expiry_and_logout_revokes_family() -> None:
    clock = FakeClock()
    store = FakeRefreshStore()
    service = RefreshTokenService(store, ttl=timedelta(days=7), clock=clock)

    expired = service.issue("user-1")
    clock.advance(days=7)
    with pytest.raises(AuthError):
        service.rotate(expired.token)

    family = service.issue("user-2")
    second = service.rotate(family.token)
    service.logout(family.token)
    with pytest.raises(AuthError):
        service.rotate(second.token)
    with pytest.raises(AuthError):
        service.rotate(family.token)
    service.logout("unknown-token")


# AUTH-06 / AUTH-13
def test_password_reset_token_hashed_short_ttl_single_use() -> None:
    clock = FakeClock()
    store = FakeResetStore()
    config = ResetLinkConfig(
        base_url="https://app.example.com",
        allowed_hosts=frozenset({"app.example.com"}),
        reset_path="/reset-password",
    )
    service = PasswordResetService(store, b"r" * 32, config, ttl=timedelta(minutes=15), clock=clock)
    issued: PasswordResetLink = service.issue_for_user("user-1", host_header="app.example.com")
    assert issued.url.startswith("https://app.example.com/reset-password?token=")
    assert issued.token not in store.items
    stored = store.items[issued.record.token_hash]
    assert stored.token_hash != issued.token
    assert len(stored.token_hash) == 64
    assert stored.expires_at == clock.now + timedelta(minutes=15)
    assert not stored.used

    assert service.consume(issued.token) == "user-1"
    with pytest.raises(AuthError):
        service.consume(issued.token)
    assert store.items[issued.record.token_hash].used


def test_password_reset_expiry_and_configuration_fail_closed() -> None:
    clock = FakeClock()
    store = FakeResetStore()
    config = ResetLinkConfig(
        base_url="https://app.example.com",
        allowed_hosts=frozenset({"app.example.com"}),
    )
    service = PasswordResetService(store, b"r" * 32, config, ttl=timedelta(minutes=5), clock=clock)
    issued = service.issue_for_user("user-1", host_header="app.example.com")
    clock.advance(minutes=5)
    with pytest.raises(AuthError):
        service.consume(issued.token)
    with pytest.raises(AuthError):
        service.consume("not-a-token")

    with pytest.raises(ConfigError):
        PasswordResetService(store, b"short", config)
    with pytest.raises(ConfigError):
        PasswordResetService(store, b"r" * 32, config, ttl=timedelta(hours=2))
    with pytest.raises(ConfigError):
        ResetLinkConfig(
            base_url="http://app.example.com", allowed_hosts=frozenset({"app.example.com"})
        )
    with pytest.raises(ConfigError):
        ResetLinkConfig(
            base_url="https://app.example.com?x=1", allowed_hosts=frozenset({"app.example.com"})
        )
    with pytest.raises(ConfigError):
        ResetLinkConfig(
            base_url="https://user@app.example.com", allowed_hosts=frozenset({"app.example.com"})
        )
    with pytest.raises(ConfigError):
        ResetLinkConfig(
            base_url="https://app.example.com", allowed_hosts=frozenset({"other.example.com"})
        )


def test_reset_link_uses_configured_base_url_not_host_header() -> None:
    store = FakeResetStore()
    config = ResetLinkConfig(
        base_url="https://app.example.com",
        allowed_hosts=frozenset({"app.example.com", "www.example.com"}),
    )
    service = PasswordResetService(store, b"r" * 32, config)
    issued = service.issue_for_user("user-1", host_header="WWW.Example.com:443")
    assert issued.url.startswith("https://app.example.com/")

    with pytest.raises(AuthError):
        service.issue_for_user("user-1", host_header="evil.example.com")
    with pytest.raises(AuthError):
        service.issue_for_user("user-1", host_header="app.example.com\r\nX-Injected: 1")
    with pytest.raises(AuthError):
        service.issue_for_user("user-1", host_header="")
    with pytest.raises(AuthError):
        service.issue_for_user("user-1", host_header=None)


def test_validate_host_header_rejects_spoofing_and_ports() -> None:
    allowed = frozenset({"app.example.com", "[::1]:8443"})
    assert validate_host_header("APP.example.com", allowed_hosts=allowed) == "app.example.com"
    assert validate_host_header("[::1]:8443", allowed_hosts=allowed) == "[::1]:8443"
    for bad in (
        "app.example.com.evil.com",
        "evil.com@app.example.com",
        "app.example.com/path",
        "app.example.com, evil.com",
        "app.example.com:8443",
        " app.example.com",
        "",
    ):
        with pytest.raises(AuthError):
            validate_host_header(bad, allowed_hosts=allowed)
    with pytest.raises(ConfigError):
        validate_host_header("app.example.com", allowed_hosts=frozenset())


# AUTH-07
def test_login_rate_limit_and_temporary_lockout() -> None:
    clock = FakeClock()
    store = FakeLoginStore()
    limiter = LoginRateLimiter(
        store,
        max_failures=3,
        lockout=timedelta(minutes=10),
        window=timedelta(minutes=15),
        clock=clock,
    )

    limiter.ensure_allowed("alice")
    for _ in range(2):
        state = limiter.record_failure("alice")
        assert state.locked_until is None
    state = limiter.record_failure("alice")
    assert state.failures == 3
    assert state.locked_until == clock.now + timedelta(minutes=10)

    with pytest.raises(RateLimitError):
        limiter.ensure_allowed("alice")
    with pytest.raises(RateLimitError):
        limiter.record_failure("alice")

    clock.advance(minutes=10)
    limiter.ensure_allowed("alice")
    assert store.get("alice") is None
    limiter.record_success("alice")
    assert store.get("alice") is None


def test_rate_limit_success_resets_and_old_failures_expire() -> None:
    clock = FakeClock()
    store = FakeLoginStore()
    limiter = LoginRateLimiter(
        store,
        max_failures=2,
        lockout=timedelta(minutes=5),
        window=timedelta(minutes=10),
        clock=clock,
    )
    limiter.record_failure("bob")
    limiter.record_success("bob")
    assert store.get("bob") is None
    limiter.ensure_allowed("bob")

    limiter.record_failure("bob")
    clock.advance(minutes=10)
    limiter.ensure_allowed("bob")
    assert store.get("bob") is None
    limiter.record_failure("bob")
    limiter.ensure_allowed("bob")

    with pytest.raises(ConfigError):
        LoginRateLimiter(store, max_failures=0)
    with pytest.raises(ValidationMoonError):
        limiter.record_failure("")


# AUTH-08
def test_webauthn_challenge_single_use_and_expiry() -> None:
    clock = FakeClock()
    store = FakeChallengeStore()
    service = WebAuthnChallengeService(store, ttl=timedelta(minutes=2), clock=clock)

    challenge = service.create("user-1", "registration")
    assert len(challenge) >= 43
    assert challenge in store.items
    consumed = service.consume(challenge)
    assert consumed.challenge == challenge
    assert consumed.subject == "user-1"
    assert consumed.purpose == "registration"
    with pytest.raises(AuthError):
        service.consume(challenge)

    auth_challenge = service.create(None, "authentication")
    clock.advance(minutes=2)
    with pytest.raises(AuthError):
        service.consume(auth_challenge)
    assert auth_challenge not in store.items

    with pytest.raises(AuthError):
        service.consume("unknown")
    with pytest.raises(ValidationMoonError):
        service.create("user-1", "invalid")  # type: ignore[arg-type]
    with pytest.raises(ConfigError):
        WebAuthnChallengeService(store, ttl=timedelta(0))


# AUTH-09 / AUTH-11
def test_jwt_signing_key_rotation_with_kid() -> None:
    clock = FakeClock()
    ring = SigningKeyRing.from_keys(
        [SigningKey(kid="k1", secret=b"a" * 32)],
        active_kid="k1",
    )
    service = JwtService(ring, issuer="https://issuer.example", audience="moon-api", clock=clock)
    token = service.issue("user-1")
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "HS256"
    assert header["kid"] == "k1"
    verified = service.verify(token)
    assert verified.subject == "user-1"
    assert verified.kid == "k1"

    rotated = ring.rotate(SigningKey(kid="k2", secret=b"b" * 32))
    rotated_service = JwtService(
        rotated, issuer="https://issuer.example", audience="moon-api", clock=clock
    )
    new_token = rotated_service.issue("user-2")
    assert jwt.get_unverified_header(new_token)["kid"] == "k2"
    assert rotated_service.verify(token).subject == "user-1"
    assert rotated_service.verify(new_token).subject == "user-2"

    no_old_key = SigningKeyRing.from_keys([SigningKey(kid="k2", secret=b"b" * 32)], active_kid="k2")
    with pytest.raises(AuthError):
        JwtService(
            no_old_key, issuer="https://issuer.example", audience="moon-api", clock=clock
        ).verify(token)


def test_signing_key_ring_validation() -> None:
    with pytest.raises(ConfigError):
        SigningKeyRing.from_keys([], active_kid="k1")
    with pytest.raises(ConfigError):
        SigningKeyRing.from_keys([SigningKey(kid="k1", secret=b"short")], active_kid="k1")
    with pytest.raises(ConfigError):
        SigningKeyRing.from_keys([SigningKey(kid="k1", secret=b"a" * 32)], active_kid="k2")
    with pytest.raises(ConfigError):
        SigningKeyRing.from_keys(
            [SigningKey(kid="k1", secret=b"a" * 32), SigningKey(kid="k1", secret=b"b" * 32)],
            active_kid="k1",
        )
    ring = SigningKeyRing.from_keys([SigningKey(kid="k1", secret=b"a" * 32)], active_kid="k1")
    with pytest.raises(ConfigError):
        ring.rotate(SigningKey(kid="k1", secret=b"c" * 32))


def test_jwt_validates_audience_issuer_expiry_and_algorithm() -> None:
    clock = FakeClock()
    ring = SigningKeyRing.from_keys([SigningKey(kid="k1", secret=b"k" * 32)], active_kid="k1")
    service = JwtService(
        ring,
        issuer="https://issuer.example",
        audience="moon-api",
        ttl=timedelta(minutes=15),
        clock=clock,
    )
    token = service.issue("user-1")

    other_aud = JwtService(ring, issuer="https://issuer.example", audience="other", clock=clock)
    with pytest.raises(AuthError):
        other_aud.verify(token)
    other_iss = JwtService(ring, issuer="https://evil.example", audience="moon-api", clock=clock)
    with pytest.raises(AuthError):
        other_iss.verify(token)

    clock.advance(minutes=15)
    with pytest.raises(AuthError):
        service.verify(token)
    clock.advance(minutes=-14)
    assert service.verify(token).subject == "user-1"

    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["aud"] == "moon-api"
    assert claims["iss"] == "https://issuer.example"
    assert claims["sub"] == "user-1"
    assert "jti" in claims and "exp" in claims and "iat" in claims

    none_token = jwt.encode(
        {
            "sub": "user-1",
            "aud": "moon-api",
            "iss": "https://issuer.example",
            "exp": 9999999999,
            "iat": 1,
            "jti": "x",
        },
        key="",
        algorithm="none",
        headers={"kid": "k1"},
    )
    with pytest.raises(AuthError):
        service.verify(none_token)
    other_alg = jwt.encode(
        {
            "sub": "user-1",
            "aud": "moon-api",
            "iss": "https://issuer.example",
            "exp": int(clock.now.timestamp()) + 100,
            "iat": int(clock.now.timestamp()),
            "jti": "x",
        },
        key="k" * 32,
        algorithm="HS512",
        headers={"kid": "k1"},
    )
    with pytest.raises(AuthError):
        service.verify(other_alg)

    unknown_kid = jwt.encode(
        {
            "sub": "user-1",
            "aud": "moon-api",
            "iss": "https://issuer.example",
            "exp": int(clock.now.timestamp()) + 100,
            "iat": int(clock.now.timestamp()),
            "jti": "x",
        },
        key="k" * 32,
        algorithm="HS256",
        headers={"kid": "missing"},
    )
    with pytest.raises(AuthError):
        service.verify(unknown_kid)
    with pytest.raises(AuthError):
        service.verify(token[:-2] + ("aa" if not token.endswith("aa") else "bb"))
    with pytest.raises(AuthError):
        service.verify("not.a.jwt")

    missing_claims = jwt.encode(
        {"sub": "user-1", "aud": "moon-api", "iss": "https://issuer.example"},
        key="k" * 32,
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    with pytest.raises(AuthError):
        service.verify(missing_claims)


# AUTH-12
def test_oauth_pkce_state_and_exact_redirect_uri() -> None:
    clock = FakeClock()
    store = FakeOAuthStateStore()
    config = OAuthProviderConfig(
        authorization_endpoint="https://provider.example/authorize",
        token_endpoint="https://provider.example/token",
        client_id="client-123",
        redirect_uri="https://app.example.com/oauth/callback",
        scopes=("openid", "profile"),
    )
    client = OAuthClient(config, store, ttl=timedelta(minutes=5), clock=clock)
    request = client.create_authorization_request(nonce="n-1")
    parsed = urlsplit(request.url)
    query = parse_qs(parsed.query)
    assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == config.authorization_endpoint
    assert query["response_type"] == ["code"]
    assert query["client_id"] == ["client-123"]
    assert query["redirect_uri"] == [config.redirect_uri]
    assert query["state"] == [request.state]
    assert query["code_challenge_method"] == ["S256"]
    assert query["scope"] == ["openid profile"]
    assert query["nonce"] == ["n-1"]
    verifier = request.code_verifier
    assert 43 <= len(verifier) <= 128
    expected_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    assert request.code_challenge == expected_challenge
    assert query["code_challenge"] == [expected_challenge]
    assert store.items[request.state].code_verifier == verifier

    callback = client.handle_callback(state=request.state, code="auth-code-1")
    assert callback.code == "auth-code-1"
    assert callback.code_verifier == verifier
    assert callback.redirect_uri == config.redirect_uri
    token_form = client.token_request_form(callback)
    assert token_form == {
        "grant_type": "authorization_code",
        "code": "auth-code-1",
        "redirect_uri": config.redirect_uri,
        "client_id": "client-123",
        "code_verifier": verifier,
    }
    with pytest.raises(AuthError):
        client.handle_callback(state=request.state, code="auth-code-1")


def test_oauth_rejects_bad_state_redirect_uri_expiry_and_overrides() -> None:
    clock = FakeClock()
    store = FakeOAuthStateStore()
    config = OAuthProviderConfig(
        authorization_endpoint="https://provider.example/authorize",
        token_endpoint="https://provider.example/token",
        client_id="client-123",
        redirect_uri="https://app.example.com/oauth/callback",
    )
    client = OAuthClient(config, store, ttl=timedelta(minutes=5), clock=clock)

    with pytest.raises(ValidationMoonError):
        client.create_authorization_request(
            extra_params={"redirect_uri": "https://evil.example/cb"}
        )
    with pytest.raises(ValidationMoonError):
        client.create_authorization_request(extra_params={"state": "fixed"})

    request = client.create_authorization_request()
    with pytest.raises(AuthError):
        client.handle_callback(
            state=request.state,
            code="code",
            redirect_uri="https://app.example.com/oauth/callback/",
        )
    with pytest.raises(AuthError):
        client.handle_callback(state=request.state, code="code")
    with pytest.raises(AuthError):
        client.handle_callback(state="unknown", code="code")
    with pytest.raises(AuthError):
        client.handle_callback(state=request.state, code="")

    expired = client.create_authorization_request()
    clock.advance(minutes=5)
    with pytest.raises(AuthError):
        client.handle_callback(state=expired.state, code="code")

    with pytest.raises(ConfigError):
        OAuthProviderConfig(
            authorization_endpoint="http://provider.example/authorize",
            token_endpoint="https://provider.example/token",
            client_id="client",
            redirect_uri="https://app.example.com/cb",
        )
    with pytest.raises(ConfigError):
        OAuthProviderConfig(
            authorization_endpoint="https://provider.example/authorize",
            token_endpoint="https://provider.example/token",
            client_id="client",
            redirect_uri="https://app.example.com/cb#fragment",
        )
    with pytest.raises(ValidationMoonError):
        client.token_request_form(object())  # type: ignore[arg-type]
