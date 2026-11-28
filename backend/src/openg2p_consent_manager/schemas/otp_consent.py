from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, model_validator

from .common import SubjectId


class OtpValidity(BaseModel):
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None


class OtpGrant(BaseModel):
    """What is asked of one data controller."""

    data_controller: str
    data_scopes: List[str] = Field(..., min_length=1)


class PartnerBindingView(BaseModel):
    """What the partner may ask for from one data controller (its active policy)."""

    data_controller: str
    allowed_data_scopes: List[str]
    allowed_purposes: List[str]
    allowed_subject_id_types: List[str]
    max_validity_duration: Optional[str] = None
    # otp: only OTP-confirmed consents are honoured at /validate.
    consent_method: str = "partner_signed"


class OtpRequestCreate(BaseModel):
    """A partner-started consent request that the subject confirms with a one-time
    code. The partner is the caller's own binding (from its token), never a field."""

    method: Literal["otp"]
    subject_id: SubjectId
    purpose: Dict[str, Any] = Field(..., examples=[{"code": "credit-assessment"}])
    # Either the flat scope list (the audience's binding), or one grant naming the
    # data controller (as the partner's /bindings lists them). One controller per request.
    data_scopes: Optional[List[str]] = Field(None, min_length=1)
    grants: Optional[List[OtpGrant]] = None
    validity: Optional[OtpValidity] = None

    @model_validator(mode="after")
    def _scopes_or_grant(self):
        if (self.data_scopes is None) == (not self.grants):
            raise ValueError("give either data_scopes or grants")
        if self.grants and len(self.grants) > 1:
            raise ValueError("one data controller per request: give one grant")
        return self


class OtpRequestResponse(BaseModel):
    id: str
    status: str
    method: str
    created_by: Optional[str] = None
    subject_id: SubjectId
    purpose: Dict[str, Any]
    data_scopes: List[str]
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None
    # Set once a correct code has granted the consent.
    consent_id: Optional[str] = None
    otp_channel: Optional[str] = None
    otp_expires_at: Optional[datetime] = None
    otp_attempts_left: Optional[int] = None
    created_at: datetime


class VerifyOtpRequest(BaseModel):
    otp: str = Field(..., min_length=4, max_length=10)


class OtpConsentGranted(BaseModel):
    """The consent created by a correct code; ``consent_id`` is what the partner
    presents (``/validate`` with ``consent_id``)."""

    consent_id: str
    consent_request_id: str
    receipt_id: Optional[str] = None
    status: str
    auth_method: str = "otp"
    subject_id: SubjectId
    purpose: Dict[str, Any]
    data_scopes: List[str]
    effective_data_scopes: List[str]
    valid_from: datetime
    valid_until: datetime
    policy_version: Optional[int] = None
