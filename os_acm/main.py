from fastapi import FastAPI

from os_acm.routes import router


def create_app() -> FastAPI:
    application = FastAPI(title="Access Control Module")
    application.include_router(router)
    return application


app = create_app()
