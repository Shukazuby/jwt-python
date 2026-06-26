from fastapi import FastAPI, HTTPException, Depends
from pydantic import BaseModel
from typing import List, Annotated
from config.database import engine, sessionLocal
from sqlalchemy.orm import Session
from config.auth import router
from config.auth import get_current_user



app = FastAPI()
app.include_router(router)

def get_db():
    db = sessionLocal()
    try:
        yield db
    finally:
        db.close()

db_dependency = Annotated[Session, Depends(get_db)]
user_dependency = Annotated[dict, Depends(get_current_user)]
    
@app.get("/")
async def user(user: user_dependency, db: db_dependency):
    if user is None:
        raise HTTPException(status_code=401, detail= "Authentication_failed")
    return {"User": user}