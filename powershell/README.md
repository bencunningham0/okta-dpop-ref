# PowerShell Okta DPoP

This folder contains the PowerShell implementation for looking up an Okta user with a DPoP-bound access token.

## Prerequisites

- PowerShell 7 or later
- `Az.Accounts` and `Az.KeyVault`
- A system-assigned or user-assigned managed identity with access to the Key Vault secrets
- A Key Vault secret containing the Okta client ID
- A Key Vault secret containing a shared RSA private key in PEM, Base64, or private JWK/JWKS form

## Usage

```powershell
.\okta-dpop\powershell\Get-OktaUserWithDpop.ps1 \
  -OktaDomain "https://your-org.okta.com" \
  -VaultName "example-keyvault" \
  -ClientIdSecretName "okta-client-id" \
  -SharedKeySecretName "okta-shared-key" \
  -UserIdOrLogin "00u123example456789" \
  -Verbose
```

Optional user-assigned identity:

```powershell
.\okta-dpop\powershell\Get-OktaUserWithDpop.ps1 \
  -OktaDomain "https://your-org.okta.com" \
  -VaultName "example-keyvault" \
  -ClientIdSecretName "okta-client-id" \
  -SharedKeySecretName "okta-shared-key" \
  -UserIdOrLogin "00u123example456789" \
  -UserAssignedIdentityClientId "00000000-0000-0000-0000-000000000000" \
  -Verbose
```

## Notes

- The script always uses the org token endpoint at `/oauth2/v1/token`.
- The script always requests the `okta.users.read` scope.
- The same shared key is used for both `private_key_jwt` and DPoP signing.
- Exact-name Key Vault secret reads suppress the noisy Az breaking-change warning to keep verbose output readable.
