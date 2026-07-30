from fastapi import APIRouter
from fastapi.responses import JSONResponse
from app.firewall.collector import get_firewall_snapshot

router = APIRouter(prefix="/firewall")


@router.get("/live")
def firewall_live():
    try:
        return get_firewall_snapshot()
    except Exception as e:
        return JSONResponse(status_code=503, content={"error": str(e)})
