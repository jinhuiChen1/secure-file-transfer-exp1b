$ErrorActionPreference = 'Stop'
$certDir = Join-Path $PSScriptRoot 'certs'
New-Item -ItemType Directory -Force -Path $certDir | Out-Null
Push-Location $certDir
try {
    if (Test-Path server.pem) { throw "Certificate already exists in $certDir." }
    '[req]', 'distinguished_name=dn', '[dn]' | Set-Content -Encoding ascii local.cnf
    openssl req -config local.cnf -x509 -newkey rsa:3072 -nodes -sha256 -days 365 -subj '/CN=Exp1B Local CA' -keyout ca.key -out ca.pem -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign'
    if ($LASTEXITCODE) { throw 'CA generation failed.' }
    openssl req -config local.cnf -new -newkey rsa:2048 -nodes -subj '/CN=localhost' -keyout server.key -out server.csr
    if ($LASTEXITCODE) { throw 'Server key generation failed.' }
    @(
        'basicConstraints=critical,CA:FALSE'
        'keyUsage=critical,digitalSignature,keyEncipherment'
        'extendedKeyUsage=serverAuth'
        'subjectAltName=DNS:localhost'
    ) | Set-Content -Encoding ascii server.ext
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 90 -sha256 -extfile server.ext
    if ($LASTEXITCODE) { throw 'Server certificate signing failed.' }
    openssl x509 -in ca.pem -outform DER -out ca.cer
    if ($LASTEXITCODE) { throw 'Windows certificate export failed.' }
    Write-Host "Import $certDir\ca.cer into the current user's Trusted Root Certification Authorities."
} finally {
    Pop-Location
}

