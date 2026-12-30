"""Pembuatan data palsu deterministik yang konsisten antar relasi."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal

from faker import Faker

from PythonMoonAPI.core.errors import ValidationMoonError
from PythonMoonAPI.generator.slug import slugify

__all__ = ["FakeDataFactory", "FakeOrder", "FakeUser"]


@dataclass(frozen=True)
class FakeUser:
    """Pengguna palsu.

    Attributes:
        id: ID pengguna unik.
        name: Nama lengkap.
        email: Email unik.
        phone: Nomor telepon.

    """

    id: str
    name: str
    email: str
    phone: str


@dataclass(frozen=True)
class FakeOrder:
    """Pesanan palsu yang merujuk pengguna.

    Attributes:
        id: ID pesanan unik.
        user_id: ID pengguna pemilik pesanan.
        amount: Nominal positif dalam mata uang ``currency``.
        currency: Kode mata uang ISO 4217.

    """

    id: str
    user_id: str
    amount: Decimal
    currency: str


class FakeDataFactory:
    """Factory data palsu dengan instance Faker dan seed terisolasi.

    Args:
        locale: Locale Faker (misalnya ``"en_US"``).
        seed: Seed numerik deterministik.

    Raises:
        ValidationMoonError: Locale atau seed tidak valid.

    Examples:
        >>> first = FakeDataFactory(seed=1)
        >>> second = FakeDataFactory(seed=1)
        >>> first.users(3) == second.users(3)
        True

    """

    def __init__(self, locale: str = "en_US", *, seed: int = 0) -> None:
        if not isinstance(locale, str) or not locale:
            raise ValidationMoonError("locale harus string tidak kosong")
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise ValidationMoonError("seed harus bilangan bulat")
        try:
            self._faker = Faker(locale)
        except (AttributeError, ImportError, ValueError) as exc:
            raise ValidationMoonError(f"locale Faker tidak valid: {locale}") from exc
        self._faker.seed_instance(seed)
        self._user_sequence = 0
        self._order_sequence = 0

    def users(self, count: int) -> list[FakeUser]:
        """Buat daftar pengguna palsu yang unik dan deterministik.

        Args:
            count: Jumlah pengguna (>= 0).

        Returns:
            Daftar :class:`FakeUser`.

        Raises:
            ValidationMoonError: ``count`` tidak valid.

        Examples:
            >>> users = FakeDataFactory(seed=2).users(2)
            >>> len(users)
            2

        """
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValidationMoonError("count harus bilangan bulat >= 0")
        result: list[FakeUser] = []
        for _ in range(count):
            self._user_sequence += 1
            sequence = self._user_sequence
            last_name = slugify(self._faker.last_name()) or "user"
            domain = self._faker.free_email_domain()
            result.append(
                FakeUser(
                    id=f"user-{sequence:05d}",
                    name=self._faker.name(),
                    email=f"user{sequence:05d}.{last_name}@{domain}",
                    phone=self._faker.phone_number(),
                )
            )
        return result

    def orders(self, users: Sequence[FakeUser], count: int) -> list[FakeOrder]:
        """Buat pesanan palsu yang selalu merujuk pengguna yang diberikan.

        Args:
            users: Daftar pengguna yang sudah dibuat (tidak boleh kosong).
            count: Jumlah pesanan (>= 0).

        Returns:
            Daftar :class:`FakeOrder` dengan ``user_id`` valid.

        Raises:
            ValidationMoonError: ``users`` kosong atau ``count`` tidak valid.

        Examples:
            >>> factory = FakeDataFactory(seed=3)
            >>> users = factory.users(2)
            >>> orders = factory.orders(users, 5)
            >>> all(order.user_id in {u.id for u in users} for order in orders)
            True

        """
        if not isinstance(users, Sequence) or isinstance(users, (str, bytes)):
            raise ValidationMoonError("users harus sequence FakeUser")
        if not users:
            raise ValidationMoonError("users tidak boleh kosong")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValidationMoonError("count harus bilangan bulat >= 0")

        result: list[FakeOrder] = []
        for _ in range(count):
            self._order_sequence += 1
            sequence = self._order_sequence
            user = users[self._faker.random_int(min=0, max=len(users) - 1)]
            cents = self._faker.random_int(min=100, max=10_000_00)
            amount = (Decimal(cents) / Decimal(100)).quantize(Decimal("0.01"))
            result.append(
                FakeOrder(
                    id=f"order-{sequence:05d}",
                    user_id=user.id,
                    amount=amount,
                    currency="USD",
                )
            )
        return result
