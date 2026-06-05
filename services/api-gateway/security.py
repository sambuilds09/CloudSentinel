import os
from fastapi import HTTPException, Security, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt

SECRET_KEY = os.getenv("JWT_SECRET", "cloudsentinel_super_secret_key_123")
ALGORITHM = "HS256"

security = HTTPBearer()

def get_current_user(auth: HTTPAuthorizationCredentials = Security(security)):
    token = auth.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        role: str = payload.get("role")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return {"username": username, "role": role}
    except JWTError:
        raise HTTPException(status_code=401, detail="Could not validate credentials")

def check_role(user: dict, required_roles: list):
    if user.get("role") not in required_roles:
        raise HTTPException(
            status_code=403, 
            detail=f"Role '{user.get('role')}' does not have permission for this action"
        )
