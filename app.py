from fastapi import FastAPI,Depends, Request, BackgroundTasks,WebSocket
from sqlalchemy import create_engine,Column, Integer, String
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from pydantic import BaseModel, Field, EmailStr
from bcrypt import hashpw, checkpw, gensalt
import jwt
import time
import threading
import multiprocessing

app = FastAPI() 

SECRET_KEY = "secretkey"
ALG = "HS256"
URI = "sqlite:///sql.db"
engine = create_engine(URI)
localSession = sessionmaker(autoflush=False,autocommit=False,bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String)
    username = Column(String)
    email = Column(String)
    password = Column(String)

def get_db():
    db = localSession()
    try:
        print("session start")
        yield db
    finally:
        db.close()
        print("session End")

@app.get("/first")
def get_first():
    print("hello world")

class Register(BaseModel):
    name:str = Field(...)
    username:str = Field(...)
    email:EmailStr = Field(...)
    password:str = Field(...)
    mobilenumber:int = Field(...)
    fathername:str = Field(...)
    mothername:str = Field(...)

@app.post("/register")
def register(req:Register, db:Session=Depends(get_db)):
    try:
        obj = req.model_dump()
        password = obj["password"]
        email = obj["email"]
        existuser = db.query(User).filter(User.email == email).first()

        if(existuser):
            return "Email already registered"
        
        hashedpass = hashpw(password.encode("utf-8"),gensalt()).decode('utf-8')

        obj["password"] = hashedpass
       
        new_user = User(**obj)
        
        db.add(new_user)
        db.commit()
    except:
        return "Error in register api"
    return "registered"

class Login(BaseModel):
    email:EmailStr = Field(...)
    password: str = Field(...)

@app.post("/login")
def login(req:Login, db:Session = Depends(get_db)):
    try:
        obj = req.model_dump()
        password = obj["password"]
        email = obj["email"]
        existuser = db.query(User).filter(User.email == email).first()

        if(not existuser):
            return "Email does not exist"
        
        is_match = checkpw(password.encode('utf-8'), existuser.password.encode('utf-8'))

        if(not is_match):
            return "Password doesnot match"

        payload = {
            "email":existuser.email,
            "username":existuser.username
        }

        token = jwt.encode(payload,SECRET_KEY,ALG)

        return {"message":"Logged in", "token":token}
    except:
        return "Error in login api"
    
def get_user(req:Request):
    auth_header = req.headers.get('authorization')
    if (not auth_header):
        return "Authorization header missing"
    try:
        token = auth_header.split(" ")[1]
    except IndexError:
        return "Token not provided in proper format"
    try:
        data = jwt.decode(token,SECRET_KEY,ALG)
        req.data = data
    except:
        return "Error in decoding jwt"
    
websocket_connections = []

@app.websocket("/ws")
async def websocket_endpoint(token: str,websocket:WebSocket):

    data = jwt.decode(token,SECRET_KEY,ALG)
    
    await websocket.accept()
    websocket_connections.append(websocket)

    await websocket.send_text("Websocket connected")

    while(True):

        client_message = await websocket.receive_text()

        for i in websocket_connections:
            if(i != websocket):
                await i.send_text(f"{data["username"]}: {client_message}")

