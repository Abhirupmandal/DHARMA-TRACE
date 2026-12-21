from .main import create_app

# ASGI entry point: uvicorn dharma_trace.asgi:app
app = create_app()
