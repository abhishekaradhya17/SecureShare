from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from database import engine
from models import Base
from auth import router as auth_router
from files import router as files_router


app = FastAPI()


# Create database tables
Base.metadata.create_all(bind=engine)


# React frontend permission
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Authentication routes
app.include_router(auth_router)

app.include_router(files_router)


@app.get("/")
def home():
    return {
        "message": "SecureShare AI Backend is running"
    }


@app.get("/api/status")
def status():
    return {
        "status": "online",
        "service": "SecureShare AI"
    }