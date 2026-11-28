from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, model_validator

from .common import ReasonCode, SubjectId


class ConsentObjectValidity(BaseModel):
    valid_from: datetime
    valid_until: datetime


class ConsentObject(BaseModel):
    """The partner's consent claims — the *payload* of the consent JWS.

    The signature is NOT a field here: the whole object is signed as a compact
    JWS (RFC 7515) and these are the claims recovered from its payload. The JWS
    protected header carries the ``alg`` and ``kid`` used to verify it.
    """

    jti: str
    subject_id: SubjectId
    data_controller: str
    aud: str
    purpose: Dict[str, Any]
    data_scopes: List[str]
    fetch_type: str = "oneshot"
    validity: ConsentObjectValidity
    issued_at: datetime

    # Tolerate JSON-LD framing keys (@context/@type) and any extra attributes.
    model_config = {"extra": "allow"}


class RequestContext(BaseModel):
    requested_scopes: Optional[List[str]] = None
    subject_id: Optional[SubjectId] = None


class ValidateRequest(BaseModel):
    # The partner-signed consent object, as a compact JWS (header.payload.sig).
    # CM recovers the claims from the payload and verifies the signature against
    # the partner's Partner-Management key referenced by the JWS ``kid``.
    # Exactly one of consent_jws / consent_id.
    consent_jws: Optional[str] = None
    # A consent the subject confirmed with an OTP (see the partner-started OTP
    # API), by its ID, and the partner that obtained it (its audience) — checked
    # against the consent.
    consent_id: Optional[str] = None
    consent_partner_id: Optional[str] = None
    partner_id: Optional[str] = None
    request_context: Optional[RequestContext] = None

    @model_validator(mode="after")
    def _one_consent(self):
        if bool(self.consent_jws) == bool(self.consent_id):
            raise ValueError("give exactly one of 'consent_jws' or 'consent_id'")
        return self


class DecisionLogResponse(BaseModel):
    model_config = {"from_attributes": True}

    id: str
    partner_id: Optional[str] = None
    consent_id: Optional[str] = None
    object_jti: Optional[str] = None
    decision: str
    reason_code: str
    detail: Optional[str] = None
    policy_version: Optional[int] = None
    created_at: datetime


class Decision(BaseModel):
    decision: str  # permit | deny
    reason_code: ReasonCode
    detail: Optional[str] = None
    consent_id: Optional[str] = None
    receipt_id: Optional[str] = None
    subject_id: Optional[SubjectId] = None
    # The consent's purpose: the use the caller may make of the data.
    purpose: Optional[Dict[str, Any]] = None
    effective_data_scopes: Optional[List[str]] = None
    valid_until: Optional[datetime] = None
    policy_version: Optional[int] = None
    evaluated_at: datetime
