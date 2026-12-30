"""Metadata embedding dan penolakan mismatch model/dimensi (AI-03)."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from PythonMoonAPI.ai.errors import EmbeddingMismatchError

__all__ = [
    "Embedding",
    "EmbeddingIndex",
    "EmbeddingModelSpec",
    "cosine_similarity",
]


@dataclass(frozen=True, slots=True)
class EmbeddingModelSpec:
    """Identitas model embedding yang dipin.

    Args:
        model: Nama model embedding.
        dimensions: Jumlah dimensi vektor.

    Examples:
        >>> EmbeddingModelSpec(model="embed-v1", dimensions=3).dimensions
        3

    """

    model: str
    dimensions: int

    def __post_init__(self) -> None:
        if not self.model.strip():
            raise ValueError("model wajib diisi.")
        if self.dimensions <= 0:
            raise ValueError("dimensions harus positif.")


@dataclass(frozen=True, slots=True)
class Embedding:
    """Vektor embedding beserta nama model dan dimensinya.

    Args:
        model: Nama model yang menghasilkan vektor.
        dimensions: Jumlah dimensi yang diklaim.
        vector: Nilai vektor.

    """

    model: str
    dimensions: int
    vector: tuple[float, ...]

    def __post_init__(self) -> None:
        if not self.model.strip():
            raise ValueError("model wajib diisi.")
        if self.dimensions <= 0:
            raise ValueError("dimensions harus positif.")
        if len(self.vector) != self.dimensions:
            raise EmbeddingMismatchError(
                f"Panjang vektor {len(self.vector)} tidak sama dengan dimensi {self.dimensions}."
            )
        if not all(math.isfinite(value) for value in self.vector):
            raise ValueError("Vektor mengandung nilai non-finite.")


def validate_embedding(embedding: Embedding, spec: EmbeddingModelSpec) -> None:
    """Pastikan embedding cocok dengan model dan dimensi yang dipin.

    Args:
        embedding: Embedding yang akan divalidasi.
        spec: Spesifikasi model yang diharapkan.

    Raises:
        EmbeddingMismatchError: Bila nama model atau dimensi berbeda.

    """
    if embedding.model != spec.model:
        raise EmbeddingMismatchError(
            f"Model embedding {embedding.model!r} tidak cocok dengan {spec.model!r}."
        )
    if embedding.dimensions != spec.dimensions:
        raise EmbeddingMismatchError(
            f"Dimensi embedding {embedding.dimensions} tidak cocok dengan {spec.dimensions}."
        )


def cosine_similarity(left: Embedding, right: Embedding) -> float:
    """Hitung kemiripan kosinus dua embedding yang kompatibel.

    Args:
        left: Embedding pertama.
        right: Embedding kedua.

    Returns:
        Nilai kemiripan antara -1 dan 1.

    Raises:
        EmbeddingMismatchError: Bila model atau dimensi tidak sama.

    """
    if left.model != right.model or left.dimensions != right.dimensions:
        raise EmbeddingMismatchError("Embedding tidak kompatibel untuk perbandingan.")
    dot = sum(a * b for a, b in zip(left.vector, right.vector, strict=True))
    norm_left = math.sqrt(sum(a * a for a in left.vector))
    norm_right = math.sqrt(sum(b * b for b in right.vector))
    return 0.0 if norm_left == 0.0 or norm_right == 0.0 else dot / (norm_left * norm_right)


class EmbeddingIndex:
    """Index embedding dengan metadata model/dimensi yang dipin.

    Index ini memvalidasi setiap penambahan dan query terhadap :class:`EmbeddingModelSpec`
    sehingga vektor dari model atau dimensi berbeda tidak pernah tercampur.

    Args:
        spec: Spesifikasi model embedding yang dipin.

    """

    def __init__(self, spec: EmbeddingModelSpec) -> None:
        self._spec = spec
        self._items: dict[str, Embedding] = {}

    @property
    def spec(self) -> EmbeddingModelSpec:
        """Spesifikasi model yang dipin index."""
        return self._spec

    def add(self, item_id: str, embedding: Embedding) -> None:
        """Tambahkan embedding setelah validasi model dan dimensi."""
        if not item_id:
            raise ValueError("item_id wajib diisi.")
        validate_embedding(embedding, self._spec)
        self._items[item_id] = embedding

    def search(self, query: Embedding, *, top_k: int = 5) -> list[tuple[str, float]]:
        """Cari ``top_k`` embedding paling mirip.

        Args:
            query: Embedding query yang harus cocok dengan spec.
            top_k: Jumlah hasil maksimum.

        Returns:
            Daftar ``(item_id, skor)`` terurut menurun.

        Raises:
            EmbeddingMismatchError: Bila query tidak cocok dengan spec.
            ValueError: Bila ``top_k`` tidak positif.

        """
        if top_k <= 0:
            raise ValueError("top_k harus positif.")
        validate_embedding(query, self._spec)
        scored = [
            (item_id, cosine_similarity(query, embedding))
            for item_id, embedding in self._items.items()
        ]
        scored.sort(key=lambda item: item[1], reverse=True)
        return scored[:top_k]

    def __len__(self) -> int:
        return len(self._items)

    def items(self) -> Sequence[tuple[str, Embedding]]:
        """Salinan daftar item tanpa membuka mutasi internal."""
        return tuple(self._items.items())
