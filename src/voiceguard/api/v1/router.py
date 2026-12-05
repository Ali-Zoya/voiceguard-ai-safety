from fastapi import APIRouter

from voiceguard.api.v1 import analytics, audits, auth, ingest, policies, system

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(ingest.router)
api_router.include_router(policies.router)
api_router.include_router(audits.router)
api_router.include_router(analytics.router)
api_router.include_router(system.router)
