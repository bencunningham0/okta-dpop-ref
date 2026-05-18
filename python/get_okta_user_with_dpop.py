#!/usr/bin/env python3
"""Get an Okta user with a DPoP-bound access token."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import time
import uuid
from typing import Any, Dict
from urllib.parse import quote

import requests
from azure.identity import ManagedIdentityCredential
from azure.keyvault.secrets import SecretClient
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Get an Okta user with DPoP using Azure Key Vault secrets.")
    parser.add_argument("--okta-domain", required=True, help="Okta domain, with or without https://")
    parser.add_argument("--vault-name", required=True, help="Azure Key Vault name")
    parser.add_argument("--client-id-secret-name", required=True, help="Key Vault secret containing the Okta client ID")
    parser.add_argument("--shared-key-secret-name", required=True, help="Key Vault secret containing the shared RSA private key")
    parser.add_argument("--user-id-or-login", required=True, help="Okta user ID or login")
    parser.add_argument("--user-assigned-identity-client-id", help="Optional client ID for a user-assigned managed identity")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    return parser.parse_args()


def verbose(enabled: bool, message: str) -> None:
    if enabled:
        print(f"VERBOSE: {message}")


def normalize_okta_domain(domain: str) -> str:
    domain = domain.strip().rstrip("/")
    if domain.startswith("http://") or domain.startswith("https://"):
        return domain
    return f"https://{domain}"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def get_secret_client(vault_name: str, managed_identity_client_id: str | None) -> SecretClient:
    credential_kwargs: Dict[str, str] = {}
    if managed_identity_client_id:
        credential_kwargs["client_id"] = managed_identity_client_id

    credential = ManagedIdentityCredential(**credential_kwargs)
    vault_url = f"https://{vault_name}.vault.azure.net"
    return SecretClient(vault_url=vault_url, credential=credential)


def get_required_secret(secret_client: SecretClient, secret_name: str, description: str, is_verbose: bool) -> str:
    verbose(is_verbose, f"Reading secret '{secret_name}' from vault '{secret_client.vault_url}'.")
    value = secret_client.get_secret(secret_name).value
    if not value or not value.strip():
        raise ValueError(f"Key Vault secret '{secret_name}' was empty. Store the {description} in the secret and retry.")
    return value.strip()


def load_private_jwk(secret_text: str) -> rsa.RSAPrivateKey:
    try:
        payload = json.loads(secret_text)
    except json.JSONDecodeError as exc:
        raise ValueError("JWK key material was not valid JSON.") from exc

    jwk = payload
    if isinstance(payload, dict) and "keys" in payload:
        private_keys = [item for item in payload["keys"] if item.get("d")]
        if not private_keys:
            raise ValueError("JWKS did not contain a private RSA key.")
        if len(private_keys) > 1:
            raise ValueError("JWKS contained multiple private keys. Store a single private JWK in the secret.")
        jwk = private_keys[0]

    if jwk.get("kty") != "RSA":
        raise ValueError(f"JWK key type '{jwk.get('kty')}' is not supported. Only RSA keys are supported.")

    required_fields = ("n", "e", "d", "p", "q", "dp", "dq", "qi")
    for field_name in required_fields:
        if not jwk.get(field_name):
            raise ValueError(f"JWK was missing required RSA field '{field_name}'.")

    public_numbers = rsa.RSAPublicNumbers(
        e=int.from_bytes(b64url_decode(jwk["e"]), "big"),
        n=int.from_bytes(b64url_decode(jwk["n"]), "big"),
    )
    private_numbers = rsa.RSAPrivateNumbers(
        p=int.from_bytes(b64url_decode(jwk["p"]), "big"),
        q=int.from_bytes(b64url_decode(jwk["q"]), "big"),
        d=int.from_bytes(b64url_decode(jwk["d"]), "big"),
        dmp1=int.from_bytes(b64url_decode(jwk["dp"]), "big"),
        dmq1=int.from_bytes(b64url_decode(jwk["dq"]), "big"),
        iqmp=int.from_bytes(b64url_decode(jwk["qi"]), "big"),
        public_numbers=public_numbers,
    )
    return private_numbers.private_key()


def load_private_key(secret_text: str) -> rsa.RSAPrivateKey:
    stripped = secret_text.strip()
    if stripped.count(".") == 2 and all(part for part in stripped.split(".")):
        raise ValueError("Key Vault secret contains a JWT token, not private key material. Store a PEM, Base64-encoded RSA key, or private JWK instead.")

    if stripped.startswith("{") or stripped.startswith("["):
        return load_private_jwk(stripped)

    if "-----BEGIN" in stripped:
        return serialization.load_pem_private_key(stripped.encode("utf-8"), password=None)

    try:
        decoded = base64.b64decode(stripped)
    except Exception as exc:
        raise ValueError("Key material was not recognized as PEM, JWK, or Base64 text.") from exc

    try:
        decoded_text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        decoded_text = ""

    if "-----BEGIN" in decoded_text:
        return serialization.load_pem_private_key(decoded_text.encode("utf-8"), password=None)

    return serialization.load_der_private_key(decoded, password=None)


def build_public_jwk(private_key: rsa.RSAPrivateKey) -> Dict[str, str]:
    public_numbers = private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "e": b64url_encode(public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, "big")),
        "n": b64url_encode(public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, "big")),
        "alg": "RS256",
        "use": "sig",
    }


def get_jwk_thumbprint(public_jwk: Dict[str, str]) -> str:
    canonical = json.dumps({"e": public_jwk["e"], "kty": public_jwk["kty"], "n": public_jwk["n"]}, separators=(",", ":"))
    return b64url_encode(hashlib.sha256(canonical.encode("utf-8")).digest())


def encode_jwt(header: Dict[str, Any], payload: Dict[str, Any], key: rsa.RSAPrivateKey) -> str:
    header_json = json.dumps(header, separators=(",", ":")).encode("utf-8")
    payload_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    signing_input = f"{b64url_encode(header_json)}.{b64url_encode(payload_json)}".encode("ascii")
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input.decode('ascii')}.{b64url_encode(signature)}"


def new_client_assertion(client_id: str, audience: str, key: rsa.RSAPrivateKey) -> str:
    issued_at = int(time.time())
    return encode_jwt(
        {"alg": "RS256", "typ": "JWT"},
        {
            "aud": audience,
            "iss": client_id,
            "sub": client_id,
            "iat": issued_at,
            "exp": issued_at + 300,
            "jti": str(uuid.uuid4()),
        },
        key,
    )


def new_dpop_proof(method: str, uri: str, key: rsa.RSAPrivateKey, public_jwk: Dict[str, str], nonce: str | None = None, access_token: str | None = None) -> str:
    payload: Dict[str, Any] = {
        "htm": method.upper(),
        "htu": uri,
        "iat": int(time.time()),
        "jti": str(uuid.uuid4()),
    }
    if nonce:
        payload["nonce"] = nonce
    if access_token:
        payload["ath"] = b64url_encode(hashlib.sha256(access_token.encode("utf-8")).digest())

    return encode_jwt({"typ": "dpop+jwt", "alg": "RS256", "jwk": public_jwk}, payload, key)


def parse_response_error(response: requests.Response) -> str:
    try:
        payload = response.json()
    except ValueError:
        return response.text or "No additional error details were returned."

    for field_name in ("error_description", "errorSummary", "error"):
        value = payload.get(field_name)
        if value:
            return str(value)
    return response.text or "No additional error details were returned."


def request_access_token(session: requests.Session, token_endpoint: str, client_id: str, key: rsa.RSAPrivateKey, public_jwk: Dict[str, str], is_verbose: bool) -> str:
    nonce = None
    for attempt in range(2):
        headers = {
            "Accept": "application/json",
            "DPoP": new_dpop_proof("POST", token_endpoint, key, public_jwk, nonce=nonce),
        }
        body = {
            "grant_type": "client_credentials",
            "scope": "okta.users.read",
            "client_id": client_id,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": new_client_assertion(client_id, token_endpoint, key),
        }

        verbose(is_verbose, "Requesting DPoP-bound Okta access token.")
        response = session.post(token_endpoint, data=body, headers=headers, timeout=30)
        if response.status_code == 400:
            try:
                payload = response.json()
            except ValueError:
                payload = {}
            if payload.get("error") == "use_dpop_nonce" and attempt == 0:
                nonce = response.headers.get("dpop-nonce")
                if not nonce:
                    raise RuntimeError("Okta requested a DPoP nonce but did not return a dpop-nonce header.")
                verbose(is_verbose, "Retrying token request with DPoP nonce.")
                continue

        if response.status_code != 200:
            raise RuntimeError(f"Okta token request failed with status {response.status_code}: {parse_response_error(response)}")

        payload = response.json()
        access_token = payload.get("access_token")
        if not access_token:
            raise RuntimeError("Okta token response did not include an access_token.")
        if payload.get("token_type", "").lower() != "dpop":
            raise RuntimeError(f"Okta token response returned token_type '{payload.get('token_type')}' instead of 'DPoP'.")
        return str(access_token)

    raise RuntimeError("Okta token request exhausted its retry path without returning an access token.")


def get_okta_user(session: requests.Session, okta_domain: str, user_id_or_login: str, access_token: str, key: rsa.RSAPrivateKey, public_jwk: Dict[str, str], is_verbose: bool) -> Dict[str, Any] | None:
    user_endpoint = f"{okta_domain}/api/v1/users/{quote(user_id_or_login, safe='')}"
    nonce = None

    for attempt in range(2):
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Authorization": f"DPoP {access_token}",
            "DPoP": new_dpop_proof("GET", user_endpoint, key, public_jwk, nonce=nonce, access_token=access_token),
        }

        verbose(is_verbose, f"Requesting Okta user '{user_id_or_login}'.")
        response = session.get(user_endpoint, headers=headers, timeout=30)
        if response.status_code == 401 and attempt == 0:
            nonce = response.headers.get("dpop-nonce")
            if nonce:
                verbose(is_verbose, "Retrying user request with DPoP nonce.")
                continue

        if response.status_code == 404:
            print(f"WARNING: User not found: {user_id_or_login}")
            return None

        if response.status_code != 200:
            raise RuntimeError(f"Okta user lookup failed with status {response.status_code}: {parse_response_error(response)}")

        return response.json()

    raise RuntimeError("Okta user lookup exhausted its retry path without returning a response.")


def main() -> int:
    args = parse_args()
    okta_domain = normalize_okta_domain(args.okta_domain)
    token_endpoint = f"{okta_domain}/oauth2/v1/token"

    verbose(args.verbose, "Connecting to Azure with managed identity.")
    secret_client = get_secret_client(args.vault_name, args.user_assigned_identity_client_id)
    client_id = get_required_secret(secret_client, args.client_id_secret_name, "Okta client ID", args.verbose)
    shared_key_text = get_required_secret(secret_client, args.shared_key_secret_name, "PEM, Base64-encoded, or JWK RSA private key material", args.verbose)

    private_key = load_private_key(shared_key_text)
    public_jwk = build_public_jwk(private_key)
    verbose(args.verbose, f"Loaded key material configuration for client '{client_id}'. DPoP JKT: {get_jwk_thumbprint(public_jwk)}")

    session = requests.Session()
    access_token = request_access_token(session, token_endpoint, client_id, private_key, public_jwk, args.verbose)
    user = get_okta_user(session, okta_domain, args.user_id_or_login, access_token, private_key, public_jwk, args.verbose)

    if user is not None:
        print(json.dumps(user, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
