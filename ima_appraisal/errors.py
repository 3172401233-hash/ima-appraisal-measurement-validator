"""Exception hierarchy for the measurement validator."""


class IMABaseError(Exception):
    """Base class for every validator error."""


class PolicyError(IMABaseError):
    """A policy generation is unknown or unusable."""


class RevokedGenerationError(PolicyError):
    """A revoked/superseded policy sequence was presented for trust."""


class StaleMeasurementError(IMABaseError):
    """A measurement no longer matches the current file or policy state."""


class AppraisalError(IMABaseError):
    """Appraisal failed; no trusted workload handle is produced."""


class AttestationError(IMABaseError):
    """An integrity quote failed verification."""


class CapacityError(IMABaseError):
    """A bounded collection is full; the request is rejected fail-closed."""
