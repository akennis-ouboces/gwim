# dc01, step 1: make the certificates and create the forest. gwim-it.ps1
# restarts the VM afterwards.
$null = Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools

# A throwaway CA. AD CS would add minutes and its default templates use legacy
# CSP keys, which gwim cannot load; these keys are CNG.
$cng = @{ Provider = 'Microsoft Software Key Storage Provider'; KeyAlgorithm = 'RSA'; KeyLength = 2048; HashAlgorithm = 'SHA256' }
$root = New-SelfSignedCertificate @cng -Type Custom -Subject 'CN=gwim lab root' -CertStoreLocation Cert:\LocalMachine\My `
    -KeyUsage CertSign, CRLSign, DigitalSignature -NotAfter (Get-Date).AddDays(30) `
    -TextExtension '2.5.29.19={critical}{text}ca=1&pathlength=0'

$rootCer = "$work\root.cer"
$null = Export-Certificate -Cert $root -FilePath $rootCer
$null = Import-Certificate -FilePath $rootCer -CertStoreLocation Cert:\LocalMachine\Root
$pem = "-----BEGIN CERTIFICATE-----`n$([Convert]::ToBase64String($root.RawData, 'InsertLineBreaks') -replace "`r")`n-----END CERTIFICATE-----`n"
[IO.File]::WriteAllText("$work\root.pem", $pem)

function New-ServerCertificate([string]$Fqdn) {
    New-SelfSignedCertificate @cng -Signer $root -Subject "CN=$Fqdn" -DnsName $Fqdn -Type SSLServerAuthentication `
        -KeyExportPolicy Exportable -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddDays(29)
}

# In place before the first boot as a DC, so LDAPS comes up with it.
$null = New-ServerCertificate $dcFqdn

$web = New-ServerCertificate $webFqdn
$null = Export-PfxCertificate -Cert $web -FilePath "$work\web01.pfx" -Password $labPassword -ChainOption EndEntityCertOnly
# dc01 keeps its own certificate only, so LDAPS has just one to choose.
$web, $root | ForEach-Object { Remove-Item "Cert:\LocalMachine\My\$($_.Thumbprint)" -DeleteKey }
Send-Blob $rootCer 'pki/root.cer'
Send-Blob "$work\root.pem" 'pki/root.pem'
Send-Blob "$work\web01.pfx" 'pki/web01.pfx'

$null = Install-ADDSForest -DomainName $lab.domain -DomainNetbiosName $lab.netbios -InstallDns `
    -SafeModeAdministratorPassword $labPassword -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
Write-Output "forest $($lab.domain) created; restart needed"
