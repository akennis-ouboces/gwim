# cli01: run the suites that need a Windows client, each as a domain user. A
# client on web01 itself would not do: Windows falls back to NTLM on loopback.
Wait-Until 'the domain trust' { Test-ComputerSecureChannel }
$null = icacls "$work\logs" /grant 'Users:(OI)(CI)M'
foreach ($exe in 'integration', 'directory', 'cert') { $null = Get-Blob "bin/$exe.test.exe" }

$go = '-test.v -test.count=1'
$suites = @(
    @{ name = 'ntlm'; user = 'alice'; run = "integration.test.exe $go -server-url https://${webFqdn}:8080/ -auth-mode ntlm" }
    @{ name = 'kerberos'; user = 'alice'; run = "integration.test.exe $go -server-url https://${webFqdn}:8081/ -auth-mode kerberos" }
    @{ name = 'cert-store'; user = 'alice'; run = "cert.test.exe $go -test.run `"^(TestGetWin32Cert|TestGetCertificateFunc)$`"" }
)
foreach ($u in $lab.users | Where-Object login) {
    $suites += @{ name = "directory-$($u.sam)"; user = $u.sam
        run = "directory.test.exe $go -fixture directory.json -dc $dcFqdn -server-url https://${webFqdn}:8443/" }
}

$failed = 0
foreach ($s in $suites) {
    Start-AsDomainUser $s.name $s.user $s.run
    $log = "$work\logs\$($s.name).log"
    $code = 'timeout'
    try {
        Wait-Until $s.name -Seconds 300 { Get-Content "$work\logs\$($s.name).exit" }
        $code = "$(Get-Content "$work\logs\$($s.name).exit")".Trim()
    } catch { Stop-ScheduledTask -TaskName $s.name }

    # The Kerberos tests skip themselves when there is no ticket. In this lab
    # that is a failure, or a broken setup would look green.
    $text = if (Test-Path $log) { @(Get-Content $log) } else { @() }
    $skips = @($text -match '--- SKIP').Count
    $passes = @($text -match '--- PASS').Count
    $ok = $code -eq '0' -and $skips -eq 0 -and $passes -gt 0
    if (-not $ok) { $failed++ }
    Write-Output ('{0} {1,-16} passed={2} skipped={3} exit={4}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $s.name, $passes, $skips, $code)
    if (Test-Path $log) { Send-Blob $log "results/$($s.name).log" }
}
exit [int]($failed -gt 0)
