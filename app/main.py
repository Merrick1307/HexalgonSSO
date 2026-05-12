from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.adapters.web.fastapi.dependencies import close_runtime, init_runtime
from app.adapters.web.fastapi.oidc_routes import router as oidc_router
from app.core.config import APP_NAME, CORS_ORIGINS

app = FastAPI(title=APP_NAME, version='0.1.0')
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=['GET', 'POST', 'OPTIONS'],
    allow_headers=['Authorization', 'Content-Type'],
)


@app.on_event('startup')
async def startup() -> None:
    await init_runtime()


@app.on_event('shutdown')
async def shutdown() -> None:
    await close_runtime()


app.include_router(oidc_router)
