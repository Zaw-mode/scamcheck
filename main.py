from app import app

# Note: There is an `app/` package directory in this repo that can shadow `app.py`.
# We expose the FastAPI instance through `main:app` for reliable uvicorn startup.
