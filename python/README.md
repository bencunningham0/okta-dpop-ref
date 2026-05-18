# Python Okta DPoP

This folder contains the Python implementation for looking up an Okta user with a DPoP-bound access token.

## Prerequisites

- Python 3.10 or later recommended
- A system-assigned or user-assigned managed identity with access to the Key Vault secrets
- A Key Vault secret containing the Okta client ID
- A Key Vault secret containing a shared RSA private key in PEM, Base64, or private JWK/JWKS form

## Install

```powershell
python -m pip install -r .\okta-dpop\python\requirements.txt
```

## Usage

```powershell
python .\okta-dpop\python\get_okta_user_with_dpop.py \
  --okta-domain "https://your-org.okta.com" \
  --vault-name "example-keyvault" \
  --client-id-secret-name "okta-client-id" \
  --shared-key-secret-name "okta-shared-key" \
  --user-id-or-login "00u123example456789" \
  --verbose
```

Optional user-assigned identity:

```powershell
python .\okta-dpop\python\get_okta_user_with_dpop.py \
  --okta-domain "https://your-org.okta.com" \
  --vault-name "example-keyvault" \
  --client-id-secret-name "okta-client-id" \
  --shared-key-secret-name "okta-shared-key" \
  --user-id-or-login "00u123example456789" \
  --user-assigned-identity-client-id "00000000-0000-0000-0000-000000000000" \
  --verbose
```

## Notes

- The script signs JWTs directly with `cryptography`, so there is no `authlib` or `joserfc` dependency.
- The script uses Azure managed identity, matching the PowerShell version.
- The script always uses the org token endpoint at `/oauth2/v1/token`.
- The script always requests the `okta.users.read` scope.
- The same shared key is used for both `private_key_jwt` and DPoP signing.
