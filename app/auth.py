"""
Validación de tokens JWT — Track DEVELOPER · Sección 6 del manual (Microsoft Entra ID).

Demuestra la lección central: la API NO maneja contraseñas. Confía en un token
firmado (JWT) emitido por Entra ID, y solo verifica su firma y sus claims.

Dos modos (como los demás ejercicios):
  - Sin Entra configurado → modo DEV: generamos un par de llaves RSA local y un
    endpoint para "acuñar" tokens de prueba. Así ves AuthN/AuthZ funcionando sin Azure.
  - Con Entra (AZURE_TENANT_ID + API_AUDIENCE) → valida tokens REALES de Entra contra
    su JWKS público (las llaves con las que Entra firma).

El mecanismo de validación es idéntico en ambos modos; solo cambia de dónde sale la
llave pública. Esa es la idea: tu API valida una firma, no consulta una base de sesiones.
"""
import os
import time

import jwt  # PyJWT
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

TENANT = os.getenv("AZURE_TENANT_ID")
AUDIENCE = os.getenv("API_AUDIENCE")        # ej. api://<client-id> o el client-id
USAR_ENTRA = bool(TENANT and AUDIENCE)

# --- Modo Entra real --------------------------------------------------------
if USAR_ENTRA:
    ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
    JWKS_URL = f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys"
    _jwk_client = jwt.PyJWKClient(JWKS_URL)

# --- Modo DEV: llave RSA local (solo para la demo, NUNCA en producción) ------
DEV_ISSUER = "dev-issuer-analytia"
DEV_AUD = "api://demo-tareas"
_dev_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_DEV_PRIV = _dev_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode()
_DEV_PUB = _dev_key.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
).decode()


def acunar_token_dev(sub="usuario.demo", roles=None, exp_seg=3600) -> str:
    """Emite un JWT de prueba firmado con la llave DEV. Simula lo que hace Entra."""
    ahora = int(time.time())
    payload = {
        "sub": sub,
        "iss": DEV_ISSUER,
        "aud": DEV_AUD,
        "iat": ahora,
        "exp": ahora + exp_seg,
        "roles": roles or [],
    }
    return jwt.encode(payload, _DEV_PRIV, algorithm="RS256")


def validar_token(token: str) -> dict:
    """
    Verifica firma + issuer + audience + expiración y devuelve los claims.
    Lanza jwt.InvalidTokenError (o subclase) si algo falla. La API lo traduce a 401.
    """
    if USAR_ENTRA:
        # Entra firma con RS256; obtenemos la llave pública correcta del JWKS por su 'kid'.
        signing_key = _jwk_client.get_signing_key_from_jwt(token).key
        return jwt.decode(
            token, signing_key, algorithms=["RS256"],
            audience=AUDIENCE, issuer=ISSUER,
        )
    return jwt.decode(
        token, _DEV_PUB, algorithms=["RS256"],
        audience=DEV_AUD, issuer=DEV_ISSUER,
    )


def demo():
    """Self-check ejecutable: `python auth.py`. No requiere Azure."""
    # Token válido → se valida y trae los claims esperados.
    t = acunar_token_dev(sub="ana", roles=["admin"])
    claims = validar_token(t)
    assert claims["sub"] == "ana" and "admin" in claims["roles"], claims

    # Token manipulado → debe fallar la firma.
    manipulado = t[:-3] + ("aaa" if not t.endswith("aaa") else "bbb")
    try:
        validar_token(manipulado)
        assert False, "un token manipulado NO debería validar"
    except jwt.InvalidTokenError:
        pass

    # Token expirado → debe fallar por exp.
    expirado = acunar_token_dev(sub="ana", exp_seg=-10)
    try:
        validar_token(expirado)
        assert False, "un token expirado NO debería validar"
    except jwt.ExpiredSignatureError:
        pass

    print(f"OK — validación de JWT correcta (modo {'entra' if USAR_ENTRA else 'dev'}).")


if __name__ == "__main__":
    demo()
