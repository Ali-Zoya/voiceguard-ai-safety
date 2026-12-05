from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from voiceguard.api.deps import require_admin, require_auditor_or_admin
from voiceguard.db.models import Policy, PolicyVersion, User
from voiceguard.db.session import get_async_db
from voiceguard.schemas.policy import (
    LLMRubricConfig,
    PolicyCreateIn,
    PolicyOut,
    PolicyQuickUpdateIn,
    PolicyVersionCreateIn,
    PolicyVersionOut,
    RiskConfig,
    RulesSpec,
)
from voiceguard.services.policy_service import (
    create_policy_async,
    create_policy_version_async,
    quick_update_policy_async,
)

router = APIRouter(prefix="/policies", tags=["Policy Management"])


def _to_version_out(v: PolicyVersion) -> PolicyVersionOut:
    return PolicyVersionOut(
        id=v.id,
        policy_id=v.policy_id,
        version_number=v.version_number,
        is_active=v.is_active,
        rules_spec=RulesSpec.model_validate(v.rules_spec),
        llm_rubric=LLMRubricConfig.model_validate(v.llm_rubric),
        risk_config=RiskConfig.model_validate(v.risk_config),
        spec_checksum=v.spec_checksum,
        created_by=v.created_by,
        created_at=v.created_at,
    )


def _to_policy_out(p: Policy) -> PolicyOut:
    versions = [_to_version_out(v) for v in p.versions]
    active = next((v for v in versions if v.is_active), None)
    return PolicyOut(
        id=p.id,
        name=p.name,
        domain=p.domain,
        description=p.description,
        created_at=p.created_at,
        active_version=active,
        versions=versions,
    )


@router.get("", response_model=list[PolicyOut])
async def list_policies(
    db: AsyncSession = Depends(get_async_db),
    _: User = Depends(require_auditor_or_admin),
) -> list[PolicyOut]:
    res = await db.execute(
        select(Policy).options(selectinload(Policy.versions)).order_by(Policy.created_at.desc())
    )
    policies = res.scalars().all()
    return [_to_policy_out(p) for p in policies]


@router.post("", response_model=PolicyOut, status_code=status.HTTP_201_CREATED)
async def create_policy(
    payload: PolicyCreateIn,
    db: AsyncSession = Depends(get_async_db),
    admin: User = Depends(require_admin),
) -> PolicyOut:
    existing = (await db.execute(select(Policy).where(Policy.name == payload.name))).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Policy with this name already exists")
    policy = await create_policy_async(db=db, payload=payload, actor=admin.email)
    return _to_policy_out(policy)


@router.post("/{policy_id}/versions", response_model=PolicyVersionOut, status_code=status.HTTP_201_CREATED)
async def create_policy_version(
    policy_id: UUID,
    payload: PolicyVersionCreateIn,
    db: AsyncSession = Depends(get_async_db),
    admin: User = Depends(require_admin),
) -> PolicyVersionOut:
    try:
        v = await create_policy_version_async(db=db, policy_id=policy_id, payload=payload, actor=admin.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return _to_version_out(v)


@router.patch("/{policy_id}/quick-update", response_model=PolicyVersionOut)
async def quick_update_policy(
    policy_id: UUID,
    payload: PolicyQuickUpdateIn,
    db: AsyncSession = Depends(get_async_db),
    admin: User = Depends(require_admin),
) -> PolicyVersionOut:
    try:
        v = await quick_update_policy_async(db=db, policy_id=policy_id, patch=payload, actor=admin.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return _to_version_out(v)


@router.post("/{policy_id}/versions/{version_id}/activate", response_model=PolicyVersionOut)
async def activate_policy_version(
    policy_id: UUID,
    version_id: UUID,
    db: AsyncSession = Depends(get_async_db),
    _: User = Depends(require_admin),
) -> PolicyVersionOut:
    v = (
        await db.execute(
            select(PolicyVersion).where(PolicyVersion.id == version_id, PolicyVersion.policy_id == policy_id)
        )
    ).scalar_one_or_none()
    if v is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy version not found")

    await db.execute(update(PolicyVersion).values(is_active=False))
    v.is_active = True
    await db.commit()
    await db.refresh(v)
    return _to_version_out(v)
