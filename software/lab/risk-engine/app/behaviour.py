"""The behavioural baseline: learning mu and Sigma, not being handed a distance.

Behavioural drift is defined as a squashed Mahalanobis distance from a baseline with
mean mu and covariance Sigma. Taking that distance as an *input* would quietly assume
the hard part is already solved: somebody, somewhere, has a baseline. This module is
that somebody.

The Mahalanobis form is used rather than Euclidean distance because the observed
quantities are on incompatible scales and they correlate. Requests per
minute and bytes transferred are not comparable units, and a session that is unusual in
*both* at once is more unusual than one that is unusual in either -- which only a
covariance-aware distance can express.

Three design commitments:

**A cold baseline is not a confident one.** Until enough observations have accumulated
the baseline reports itself immature and returns a distance of zero, so an unlearned
model cannot manufacture drift out of noise. Escalating users because the system has
not seen enough of them yet would be the worst possible failure mode for a step-up.

**The covariance is regularised.** With few samples relative to dimensions the sample
covariance is singular and its inverse does not exist. Ridge regularisation keeps the
inversion well posed, at the cost of slightly understating genuine correlation -- the
right trade when the alternative is an exception on the authorisation path.

**Learning is explicit.** The baseline updates when it is told to, not silently on
every scored request. A model that trains on the traffic it is judging will drift
towards whatever it has been seeing, including an attacker's traffic, and will report
increasing confidence while doing so.
"""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

#: Observed dimensions of the behavioural baseline. Deliberately few and deliberately
#: boring: this is a laboratory stand-in for a UEBA feed, not a UEBA engine.
DIMENSIONS: tuple[str, ...] = (
    "requests_per_minute",
    "distinct_resources",
    "bytes_per_request",
    "hour_of_day",
)

#: Below this many observations the baseline declines to express an opinion.
MINIMUM_OBSERVATIONS = 30


@dataclass(frozen=True)
class BaselineState:
    """What the baseline currently believes, and how much it has seen."""

    observations: int
    mature: bool
    mean: Dict[str, float]
    variance: Dict[str, float]
    dimensions: Sequence[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "observations": self.observations,
            "mature": self.mature,
            "minimum_observations": MINIMUM_OBSERVATIONS,
            "dimensions": list(self.dimensions),
            "mean": self.mean,
            "variance": self.variance,
        }


class BehaviouralBaseline:
    """A per-subject behavioural baseline over a small, fixed feature set.

    Thread-safe. Uses Welford's online algorithm for the mean and the covariance
    accumulator, so a long-running baseline does not lose precision the way a naive
    sum-of-squares does, and so no observation history need be retained.
    """

    def __init__(
        self,
        dimensions: Sequence[str] = DIMENSIONS,
        ridge: float = 1e-3,
        minimum_observations: int = MINIMUM_OBSERVATIONS,
    ) -> None:
        self._dimensions = tuple(dimensions)
        self._n = len(self._dimensions)
        self._ridge = ridge
        self._minimum = minimum_observations

        self._lock = threading.Lock()
        self._count = 0
        self._mean = [0.0] * self._n
        self._m2 = [[0.0] * self._n for _ in range(self._n)]
        self._inverse: Optional[List[List[float]]] = None

    @property
    def dimensions(self) -> Sequence[str]:
        return self._dimensions

    @property
    def mature(self) -> bool:
        with self._lock:
            return self._count >= self._minimum

    # -- learning ------------------------------------------------------------

    def observe(self, sample: Dict[str, float]) -> None:
        """Fold one observation into the baseline (Welford, extended to covariance)."""
        vector = self._vectorise(sample)

        with self._lock:
            self._count += 1
            delta = [vector[i] - self._mean[i] for i in range(self._n)]

            for i in range(self._n):
                self._mean[i] += delta[i] / self._count

            delta2 = [vector[i] - self._mean[i] for i in range(self._n)]
            for i in range(self._n):
                for j in range(self._n):
                    self._m2[i][j] += delta[i] * delta2[j]

            # The cached inverse is now stale.
            self._inverse = None

    def observe_many(self, samples: Sequence[Dict[str, float]]) -> None:
        for sample in samples:
            self.observe(sample)

    def reset(self) -> None:
        with self._lock:
            self._count = 0
            self._mean = [0.0] * self._n
            self._m2 = [[0.0] * self._n for _ in range(self._n)]
            self._inverse = None

    # -- scoring -------------------------------------------------------------

    def distance(self, sample: Dict[str, float]) -> float:
        """The Mahalanobis distance of one observation from the baseline.

        Returns 0.0 while the baseline is immature. An unlearned model must not
        manufacture drift: escalating a user because the system has not seen enough
        of them yet is the worst available failure mode for a step-up.
        """
        vector = self._vectorise(sample)

        with self._lock:
            if self._count < self._minimum:
                return 0.0

            inverse = self._inverse or self._invert_covariance()
            self._inverse = inverse

            delta = [vector[i] - self._mean[i] for i in range(self._n)]

            quadratic = 0.0
            for i in range(self._n):
                row = inverse[i]
                quadratic += delta[i] * sum(row[j] * delta[j] for j in range(self._n))

            # Sigma^-1 is positive semi-definite, so the form is non-negative; clamp
            # floating-point dust rather than letting sqrt raise.
            return math.sqrt(max(0.0, quadratic))

    def state(self) -> BaselineState:
        with self._lock:
            divisor = max(1, self._count - 1)
            return BaselineState(
                observations=self._count,
                mature=self._count >= self._minimum,
                mean={d: self._mean[i] for i, d in enumerate(self._dimensions)},
                variance={d: self._m2[i][i] / divisor for i, d in enumerate(self._dimensions)},
                dimensions=self._dimensions,
            )

    # -- linear algebra ------------------------------------------------------

    def _invert_covariance(self) -> List[List[float]]:
        """Invert the ridge-regularised sample covariance by Gauss-Jordan elimination.

        The ridge term is what makes this safe: with few samples relative to
        dimensions the raw sample covariance is singular and has no inverse at all.
        Adding a small multiple of the identity keeps the problem well posed. The
        cost is a slight understatement of genuine correlation, which is the right
        trade when the alternative is raising an exception on the decision path.
        """
        divisor = max(1, self._count - 1)
        size = self._n

        # Augment [Sigma + ridge*I | I] and reduce.
        augmented = [
            [self._m2[i][j] / divisor + (self._ridge if i == j else 0.0) for j in range(size)]
            + [1.0 if i == k else 0.0 for k in range(size)]
            for i in range(size)
        ]

        for column in range(size):
            # Partial pivoting, for numerical stability rather than correctness.
            pivot_row = max(range(column, size), key=lambda r: abs(augmented[r][column]))
            if abs(augmented[pivot_row][column]) < 1e-12:
                # Still singular despite the ridge. Fall back to the identity, which
                # degrades the Mahalanobis distance to a Euclidean one rather than
                # failing the request.
                return [[1.0 if i == j else 0.0 for j in range(size)] for i in range(size)]

            augmented[column], augmented[pivot_row] = augmented[pivot_row], augmented[column]

            pivot = augmented[column][column]
            augmented[column] = [value / pivot for value in augmented[column]]

            for row in range(size):
                if row == column:
                    continue
                factor = augmented[row][column]
                if factor == 0.0:
                    continue
                augmented[row] = [
                    augmented[row][k] - factor * augmented[column][k] for k in range(2 * size)
                ]

        return [row[size:] for row in augmented]

    def _vectorise(self, sample: Dict[str, float]) -> List[float]:
        missing = [d for d in self._dimensions if d not in sample]
        if missing:
            raise ValueError(f"behavioural sample is missing: {', '.join(missing)}")

        return [float(sample[d]) for d in self._dimensions]


class BaselineRegistry:
    """Per-subject baselines.

    Behaviour is only meaningful relative to a subject: a distance from *the average
    user* says very little, whereas a distance from *this user's own history* is the
    quantity the behavioural-deviation feature is meant to capture.
    """

    def __init__(self, dimensions: Sequence[str] = DIMENSIONS) -> None:
        self._dimensions = tuple(dimensions)
        self._lock = threading.Lock()
        self._baselines: Dict[str, BehaviouralBaseline] = {}

    def for_subject(self, subject: str) -> BehaviouralBaseline:
        with self._lock:
            baseline = self._baselines.get(subject)
            if baseline is None:
                baseline = BehaviouralBaseline(self._dimensions)
                self._baselines[subject] = baseline
            return baseline

    def observe(self, subject: str, sample: Dict[str, float]) -> None:
        self.for_subject(subject).observe(sample)

    def distance(self, subject: str, sample: Dict[str, float]) -> float:
        return self.for_subject(subject).distance(sample)

    def subjects(self) -> List[str]:
        with self._lock:
            return sorted(self._baselines)

    def state(self, subject: str) -> BaselineState:
        return self.for_subject(subject).state()
