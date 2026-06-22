"""
API protegida con JWT — Track DEVELOPER · Sección 6 (Microsoft Entra ID).

Tres endpoints que muestran la diferencia AuthN vs AuthZ:
  - /publico   → cualquiera (sin token).
  - /privado   → requiere un token VÁLIDO (autenticación / AuthN).
  - /admin     → requiere token válido Y el rol 'admin' (autorización / AuthZ).

En modo DEV expone además /dev/token para acuñar tokens de prueba.
Arrancar:  uvicorn main:app --reload   →   http://localhost:8000/docs
"""
from fastapi import FastAPI, Depends, HTTPException, Header

import jwt
import auth

app = FastAPI(title="API protegida con Entra ID — Capacitación", version="1.0.0")


def requiere_token(authorization: str = Header(None)) -> dict:
    """Dependencia: exige 'Authorization: Bearer <token>' y lo valida."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Falta el header 'Authorization: Bearer <token>'.")
    token = authorization.split(" ", 1)[1]
    try:
        return auth.validar_token(token)
    except jwt.InvalidTokenError as e:
        # No filtramos detalle interno: token inválido es 401, punto.
        raise HTTPException(401, f"Token inválido o expirado ({type(e).__name__}).")


def requiere_rol(rol: str):
    """Dependencia parametrizada: además del token, exige un rol en los claims."""
    def dep(claims: dict = Depends(requiere_token)) -> dict:
        if rol not in claims.get("roles", []):
            raise HTTPException(403, f"Requiere el rol '{rol}'. Tienes: {claims.get('roles', [])}")
        return claims
    return dep


@app.get("/publico", tags=["demo"])
def publico():
    return {"mensaje": "Esto lo ve cualquiera, sin token."}


@app.get("/privado", tags=["demo"])
def privado(claims: dict = Depends(requiere_token)):
    return {"mensaje": f"Hola {claims['sub']}, tu token es válido.", "claims": claims}


@app.get("/admin", tags=["demo"])
def admin(claims: dict = Depends(requiere_rol("admin"))):
    return {"mensaje": f"{claims['sub']} entró a zona admin.", "roles": claims["roles"]}


# --- Solo en modo DEV: ayuda para conseguir un token de prueba --------------
if not auth.USAR_ENTRA:
    @app.get("/dev/token", tags=["dev"])
    def dev_token(sub: str = "usuario.demo", admin: bool = False):
        """
        ⚠️ SOLO DEMO. Acuña un JWT firmado localmente para probar /privado y /admin.
        En producción este token lo emite Entra ID tras el login del usuario.
        """
        roles = ["admin"] if admin else ["lector"]
        return {"access_token": auth.acunar_token_dev(sub=sub, roles=roles), "roles": roles}
