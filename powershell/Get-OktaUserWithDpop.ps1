<#
.SYNOPSIS
Gets an Okta user with a DPoP-bound access token.

.DESCRIPTION
Uses a managed identity to read an Okta client ID and shared private key from Azure Key Vault,
requests a DPoP-bound Okta access token with private_key_jwt client authentication,
and then calls the Okta Users API.

.PARAMETER OktaDomain
Okta domain, with or without the https:// prefix.

.PARAMETER VaultName
Azure Key Vault name that stores the Okta client ID and shared signing key.

.PARAMETER ClientIdSecretName
Key Vault secret name containing the Okta client ID.

.PARAMETER SharedKeySecretName
Key Vault secret name containing the shared RSA private key used for both private_key_jwt and DPoP signing.

.PARAMETER UserIdOrLogin
Okta user ID or login to retrieve from /api/v1/users/{idOrLogin}.

.PARAMETER UserAssignedIdentityClientId
Optional client ID for a user-assigned managed identity. Omit this for a system-assigned identity.

.EXAMPLE
.\Get-OktaUserWithDpop.ps1 -OktaDomain https://your-org.okta.com -VaultName example-keyvault -ClientIdSecretName okta-client-id -SharedKeySecretName okta-shared-key -UserIdOrLogin 00u123example456789 -Verbose
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OktaDomain,

    [Parameter(Mandatory)]
    [string]$VaultName,

    [Parameter(Mandatory)]
    [string]$ClientIdSecretName,

    [Parameter(Mandatory)]
    [string]$SharedKeySecretName,

    [Parameter(Mandatory)]
    [string]$UserIdOrLogin,

    [string]$UserAssignedIdentityClientId
)

function Test-IsNullOrWhiteSpace {
    param([AllowNull()][string]$Value)

    return [string]::IsNullOrWhiteSpace($Value)
}

function ConvertTo-Base64Url {
    param([Parameter(Mandatory)][byte[]]$Bytes)

    return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-Base64Url {
    param([Parameter(Mandatory)][string]$Value)

    $base64 = $Value.Replace('-', '+').Replace('_', '/')
    switch ($base64.Length % 4) {
        2 { $base64 += '==' }
        3 { $base64 += '=' }
        0 { }
        default { throw 'Base64Url input length was invalid.' }
    }

    return [Convert]::FromBase64String($base64)
}

function Get-UnixTimeSeconds {
    return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
}

function New-JwtId {
    return [guid]::NewGuid().ToString()
}

function Get-NormalizedOktaDomain {
    param([Parameter(Mandatory)][string]$Domain)

    $trimmedDomain = $Domain.Trim()
    if ($trimmedDomain -match '^https?://') {
        return $trimmedDomain.TrimEnd('/')
    }

    return "https://$($trimmedDomain.TrimEnd('/'))"
}

function Get-RequiredSecretValue {
    param(
        [Parameter(Mandatory)][string]$VaultName,
        [Parameter(Mandatory)][string]$SecretName,
        [Parameter(Mandatory)][string]$Description
    )

    Write-Verbose "Reading secret '$SecretName' from vault '$VaultName'."
    $secretText = Get-AzKeyVaultSecret -VaultName $VaultName -Name $SecretName -AsPlainText -WarningAction SilentlyContinue -ErrorAction Stop
    if (Test-IsNullOrWhiteSpace -Value $secretText) {
        throw "Key Vault secret '$SecretName' was empty. Store the $Description in the secret and retry."
    }

    return $secretText.Trim()
}

function Connect-AzureWithManagedIdentity {
    param([string]$IdentityClientId)

    $connectParameters = @{
        Identity              = $true
        Scope                 = 'Process'
        SkipContextPopulation = $true
        ErrorAction           = 'Stop'
    }

    if (-not (Test-IsNullOrWhiteSpace -Value $IdentityClientId)) {
        $connectParameters.AccountId = $IdentityClientId
    }

    Write-Verbose 'Connecting to Azure with managed identity.'
    Connect-AzAccount @connectParameters | Out-Null
}

function Import-RsaPrivateJwk {
    param([Parameter(Mandatory)][string]$SecretText)

    try {
        $json = $SecretText | ConvertFrom-Json -Depth 30
    }
    catch {
        throw 'JWK key material was not valid JSON.'
    }

    $jwk = $json
    if ($null -ne $json.keys) {
        $privateKeys = @($json.keys | Where-Object { -not (Test-IsNullOrWhiteSpace -Value $_.d) })
        if ($privateKeys.Count -eq 0) {
            throw 'JWKS did not contain a private RSA key.'
        }

        if ($privateKeys.Count -gt 1) {
            throw 'JWKS contained multiple private keys. Store a single private JWK in the secret.'
        }

        $jwk = $privateKeys[0]
    }

    if ($jwk.kty -ne 'RSA') {
        throw "JWK key type '$($jwk.kty)' is not supported. Only RSA keys are supported."
    }

    foreach ($requiredField in 'n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi') {
        if (Test-IsNullOrWhiteSpace -Value $jwk.$requiredField) {
            throw "JWK was missing required RSA field '$requiredField'."
        }
    }

    $parameters = [System.Security.Cryptography.RSAParameters]::new()
    $parameters.Modulus = ConvertFrom-Base64Url -Value $jwk.n
    $parameters.Exponent = ConvertFrom-Base64Url -Value $jwk.e
    $parameters.D = ConvertFrom-Base64Url -Value $jwk.d
    $parameters.P = ConvertFrom-Base64Url -Value $jwk.p
    $parameters.Q = ConvertFrom-Base64Url -Value $jwk.q
    $parameters.DP = ConvertFrom-Base64Url -Value $jwk.dp
    $parameters.DQ = ConvertFrom-Base64Url -Value $jwk.dq
    $parameters.InverseQ = ConvertFrom-Base64Url -Value $jwk.qi

    $rsa = [System.Security.Cryptography.RSA]::Create()
    try {
        $rsa.ImportParameters($parameters)
        return $rsa
    }
    catch {
        $rsa.Dispose()
        throw 'JWK key material could not be imported as an RSA private key.'
    }
}

function Import-RsaPrivateKey {
    param([Parameter(Mandatory)][string]$SecretText)

    $trimmedText = $SecretText.Trim()
    if ($trimmedText -match '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$') {
        throw 'Key Vault secret contains a JWT token, not private key material. Store a PEM, Base64-encoded RSA key, or private JWK instead.'
    }

    if ($trimmedText.TrimStart() -match '^[\{\[]') {
        return Import-RsaPrivateJwk -SecretText $trimmedText
    }

    $rsa = [System.Security.Cryptography.RSA]::Create()
    try {
        if ($trimmedText -match '-----BEGIN [A-Z ]*PRIVATE KEY-----') {
            $rsa.ImportFromPem($trimmedText.ToCharArray())
            return $rsa
        }

        try {
            $decodedBytes = [Convert]::FromBase64String($trimmedText)
        }
        catch {
            throw 'Key material was not recognized as PEM, JWK, or Base64 text.'
        }

        $decodedText = [System.Text.Encoding]::UTF8.GetString($decodedBytes)
        if ($decodedText -match '-----BEGIN [A-Z ]*PRIVATE KEY-----') {
            $rsa.ImportFromPem($decodedText.ToCharArray())
            return $rsa
        }

        $bytesRead = 0
        try {
            $rsa.ImportPkcs8PrivateKey($decodedBytes, [ref]$bytesRead)
            return $rsa
        }
        catch {
        }

        try {
            $rsa.ImportRSAPrivateKey($decodedBytes, [ref]$bytesRead)
            return $rsa
        }
        catch {
        }

        throw 'Key material could not be imported as PEM, PKCS#8, PKCS#1, or private JWK RSA key data.'
    }
    catch {
        $rsa.Dispose()
        throw
    }
}

function Get-RsaPublicJwk {
    param([Parameter(Mandatory)][System.Security.Cryptography.RSA]$Rsa)

    $parameters = $Rsa.ExportParameters($false)
    return [ordered]@{
        kty = 'RSA'
        e   = ConvertTo-Base64Url -Bytes $parameters.Exponent
        n   = ConvertTo-Base64Url -Bytes $parameters.Modulus
        alg = 'RS256'
        use = 'sig'
    }
}

function Get-JwkThumbprint {
    param([Parameter(Mandatory)][hashtable]$Jwk)

    $canonicalJwk = [ordered]@{
        e   = $Jwk.e
        kty = $Jwk.kty
        n   = $Jwk.n
    }

    $canonicalJson = $canonicalJwk | ConvertTo-Json -Compress -Depth 5
    $hashBytes = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($canonicalJson))
    return ConvertTo-Base64Url -Bytes $hashBytes
}

function New-SignedJwt {
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.RSA]$Rsa,
        [Parameter(Mandatory)][hashtable]$Header,
        [Parameter(Mandatory)][hashtable]$Payload
    )

    $headerJson = $Header | ConvertTo-Json -Compress -Depth 20
    $payloadJson = $Payload | ConvertTo-Json -Compress -Depth 20
    $encodedHeader = ConvertTo-Base64Url -Bytes ([System.Text.Encoding]::UTF8.GetBytes($headerJson))
    $encodedPayload = ConvertTo-Base64Url -Bytes ([System.Text.Encoding]::UTF8.GetBytes($payloadJson))
    $unsignedToken = "$encodedHeader.$encodedPayload"
    $signatureBytes = $Rsa.SignData(
        [System.Text.Encoding]::UTF8.GetBytes($unsignedToken),
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    )

    return "$unsignedToken.$(ConvertTo-Base64Url -Bytes $signatureBytes)"
}

function New-ClientAssertionJwt {
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.RSA]$Rsa,
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][string]$Audience
    )

    $issuedAt = Get-UnixTimeSeconds
    $payload = [ordered]@{
        aud = $Audience
        iss = $ClientId
        sub = $ClientId
        iat = $issuedAt
        exp = $issuedAt + 300
        jti = New-JwtId
    }

    return New-SignedJwt -Rsa $Rsa -Header @{ alg = 'RS256'; typ = 'JWT' } -Payload $payload
}

function New-DPoPProof {
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.RSA]$Rsa,
        [Parameter(Mandatory)][hashtable]$PublicJwk,
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [string]$Nonce,
        [string]$AccessToken
    )

    $payload = [ordered]@{
        htm = $Method.ToUpperInvariant()
        htu = $Uri
        iat = Get-UnixTimeSeconds
        jti = New-JwtId
    }

    if (-not (Test-IsNullOrWhiteSpace -Value $Nonce)) {
        $payload.nonce = $Nonce
    }

    if (-not (Test-IsNullOrWhiteSpace -Value $AccessToken)) {
        $hashBytes = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($AccessToken))
        $payload.ath = ConvertTo-Base64Url -Bytes $hashBytes
    }

    return New-SignedJwt -Rsa $Rsa -Header @{ typ = 'dpop+jwt'; alg = 'RS256'; jwk = $PublicJwk } -Payload $payload
}

function Invoke-JsonWebRequest {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][ValidateSet('Get', 'Post')][string]$Method,
        [Parameter(Mandatory)][hashtable]$Headers,
        $Body,
        [string]$ContentType
    )

    $invokeParameters = @{
        Uri                = $Uri
        Method             = $Method
        Headers            = $Headers
        SkipHttpErrorCheck = $true
        ErrorAction        = 'Stop'
    }

    if ($null -ne $Body) {
        $invokeParameters.Body = $Body
    }

    if (-not (Test-IsNullOrWhiteSpace -Value $ContentType)) {
        $invokeParameters.ContentType = $ContentType
    }

    $response = Invoke-WebRequest @invokeParameters
    $body = $null
    if (-not (Test-IsNullOrWhiteSpace -Value $response.Content)) {
        try {
            $body = $response.Content | ConvertFrom-Json -Depth 30
        }
        catch {
        }
    }

    return [pscustomobject]@{
        StatusCode = [int]$response.StatusCode
        Headers    = $response.Headers
        Body       = $body
        RawContent = $response.Content
    }
}

function Get-HeaderValue {
    param(
        [Parameter(Mandatory)]$Headers,
        [Parameter(Mandatory)][string]$Name
    )

    foreach ($key in $Headers.Keys) {
        if ($key -ieq $Name) {
            $value = $Headers[$key]
            if ($value -is [string]) {
                return $value
            }

            if ($value -is [System.Collections.IEnumerable]) {
                foreach ($item in $value) {
                    return [string]$item
                }
            }

            return [string]$value
        }
    }

    return $null
}

function Get-ResponseErrorMessage {
    param([Parameter(Mandatory)]$Response)

    if ($null -ne $Response.Body) {
        foreach ($propertyName in 'error_description', 'errorSummary', 'error') {
            if (-not (Test-IsNullOrWhiteSpace -Value $Response.Body.$propertyName)) {
                return [string]$Response.Body.$propertyName
            }
        }
    }

    if (-not (Test-IsNullOrWhiteSpace -Value $Response.RawContent)) {
        return $Response.RawContent
    }

    return 'No additional error details were returned.'
}

function Request-OktaAccessToken {
    param(
        [Parameter(Mandatory)][string]$TokenEndpoint,
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][System.Security.Cryptography.RSA]$Rsa,
        [Parameter(Mandatory)][hashtable]$PublicJwk
    )

    $headers = @{ Accept = 'application/json' }
    $nonce = $null

    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        $headers.DPoP = New-DPoPProof -Rsa $Rsa -PublicJwk $PublicJwk -Method 'POST' -Uri $TokenEndpoint -Nonce $nonce
        $body = @{
            grant_type            = 'client_credentials'
            scope                 = 'okta.users.read'
            client_id             = $ClientId
            client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
            client_assertion      = New-ClientAssertionJwt -Rsa $Rsa -ClientId $ClientId -Audience $TokenEndpoint
        }

        Write-Verbose 'Requesting DPoP-bound Okta access token.'
        $response = Invoke-JsonWebRequest -Uri $TokenEndpoint -Method 'Post' -Headers $headers -Body $body -ContentType 'application/x-www-form-urlencoded'

        if ($response.StatusCode -eq 400 -and $response.Body.error -eq 'use_dpop_nonce' -and $attempt -eq 0) {
            $nonce = Get-HeaderValue -Headers $response.Headers -Name 'dpop-nonce'
            if (Test-IsNullOrWhiteSpace -Value $nonce) {
                throw 'Okta requested a DPoP nonce but did not return a dpop-nonce header.'
            }

            Write-Verbose 'Retrying token request with DPoP nonce.'
            continue
        }

        if ($response.StatusCode -ne 200) {
            throw "Okta token request failed with status $($response.StatusCode): $(Get-ResponseErrorMessage -Response $response)"
        }

        if ($null -eq $response.Body -or (Test-IsNullOrWhiteSpace -Value $response.Body.access_token)) {
            throw 'Okta token response did not include an access_token.'
        }

        if ($response.Body.token_type -ine 'DPoP') {
            throw "Okta token response returned token_type '$($response.Body.token_type)' instead of 'DPoP'."
        }

        return [string]$response.Body.access_token
    }

    throw 'Okta token request exhausted its retry path without returning an access token.'
}

function Get-OktaUser {
    param(
        [Parameter(Mandatory)][string]$OktaDomain,
        [Parameter(Mandatory)][string]$UserIdOrLogin,
        [Parameter(Mandatory)][string]$AccessToken,
        [Parameter(Mandatory)][System.Security.Cryptography.RSA]$Rsa,
        [Parameter(Mandatory)][hashtable]$PublicJwk
    )

    $userEndpoint = "$OktaDomain/api/v1/users/$([System.Uri]::EscapeDataString($UserIdOrLogin))"
    $headers = @{
        Accept        = 'application/json'
        'Content-Type' = 'application/json'
        Authorization = "DPoP $AccessToken"
    }

    $nonce = $null
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        $headers.DPoP = New-DPoPProof -Rsa $Rsa -PublicJwk $PublicJwk -Method 'GET' -Uri $userEndpoint -Nonce $nonce -AccessToken $AccessToken

        Write-Verbose "Requesting Okta user '$UserIdOrLogin'."
        $response = Invoke-JsonWebRequest -Uri $userEndpoint -Method 'Get' -Headers $headers

        if ($response.StatusCode -eq 401 -and $attempt -eq 0) {
            $nonce = Get-HeaderValue -Headers $response.Headers -Name 'dpop-nonce'
            if (-not (Test-IsNullOrWhiteSpace -Value $nonce)) {
                Write-Verbose 'Retrying user request with DPoP nonce.'
                continue
            }
        }

        if ($response.StatusCode -eq 404) {
            Write-Warning "User not found: $UserIdOrLogin"
            return $null
        }

        if ($response.StatusCode -ne 200) {
            throw "Okta user lookup failed with status $($response.StatusCode): $(Get-ResponseErrorMessage -Response $response)"
        }

        return $response.Body
    }

    throw 'Okta user lookup exhausted its retry path without returning a response.'
}

$rsa = $null

try {
    if ($PSVersionTable.PSVersion.Major -lt 7) {
        throw 'This script requires PowerShell 7 or later.'
    }

    foreach ($commandName in 'Connect-AzAccount', 'Get-AzKeyVaultSecret') {
        if (-not (Get-Command -Name $commandName -ErrorAction SilentlyContinue)) {
            throw "$commandName was not found. Install or import the required Az modules and retry."
        }
    }

    $normalizedOktaDomain = Get-NormalizedOktaDomain -Domain $OktaDomain
    $tokenEndpoint = "$normalizedOktaDomain/oauth2/v1/token"

    Connect-AzureWithManagedIdentity -IdentityClientId $UserAssignedIdentityClientId

    $clientId = Get-RequiredSecretValue -VaultName $VaultName -SecretName $ClientIdSecretName -Description 'Okta client ID'
    $sharedKeyText = Get-RequiredSecretValue -VaultName $VaultName -SecretName $SharedKeySecretName -Description 'PEM, Base64-encoded, or JWK RSA private key material'

    $rsa = Import-RsaPrivateKey -SecretText $sharedKeyText
    $publicJwk = Get-RsaPublicJwk -Rsa $rsa
    $dpopJkt = Get-JwkThumbprint -Jwk $publicJwk
    Write-Verbose "Loaded key material configuration for client '$clientId'. DPoP JKT: $dpopJkt"

    $accessToken = Request-OktaAccessToken -TokenEndpoint $tokenEndpoint -ClientId $clientId -Rsa $rsa -PublicJwk $publicJwk
    $user = Get-OktaUser -OktaDomain $normalizedOktaDomain -UserIdOrLogin $UserIdOrLogin -AccessToken $accessToken -Rsa $rsa -PublicJwk $publicJwk

    if ($null -ne $user) {
        $user
    }
}
catch {
    Write-Error $_
    exit 1
}
finally {
    if ($null -ne $rsa) {
        $rsa.Dispose()
    }
}
