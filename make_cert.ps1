$ErrorActionPreference='Stop'
$name='Midnight Test'
Get-ChildItem Cert:\LocalMachine\My |
    Where-Object { $_.Subject -eq "CN=$name" } |
    ForEach-Object { Remove-Item -Path ("Cert:\LocalMachine\My\" + $_.Thumbprint) -Force }
$cert = New-SelfSignedCertificate -Subject "CN=$name" `
    -CertStoreLocation Cert:\LocalMachine\My `
    -KeyUsage DigitalSignature -KeyLength 4096 -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable `
    -NotAfter (Get-Date).AddYears(10) `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3,1.3.6.1.5.5.7.3.5')
foreach ($s in 'Root','TrustedPublisher') {
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($s,'LocalMachine')
    $store.Open('ReadWrite'); $store.Add($cert); $store.Close()
}
$pwd = ConvertTo-SecureString -String 'midnight' -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath '.\SentexDev.pfx' -Password $pwd | Out-Null
Export-Certificate -Cert $cert -FilePath '.\SentexDev.cer' | Out-Null
$cert.Thumbprint