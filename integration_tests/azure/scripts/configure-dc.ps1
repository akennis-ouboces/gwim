# dc01, step 2, after the restart: create the users and groups in directory.json.
Wait-Until 'Active Directory' { Get-ADDomain -Server localhost }
Wait-Until 'SYSVOL to be shared' { Test-Path "\\localhost\SYSVOL\$($lab.domain)" }

# Members use this DNS server for Azure names too.
Set-DnsServerForwarder -IPAddress 168.63.129.16

foreach ($ou in $lab.usersOU, $lab.groupsOU) {
    New-ADOrganizationalUnit -Name $ou -Path $domainDN -ProtectedFromAccidentalDeletion $false
}
$groupsDN = "OU=$($lab.groupsOU),$domainDN"

# A sAMAccountName allows fewer characters than a group's name does.
function Get-GroupSam([string]$Name) { $Name -replace '[^A-Za-z0-9 -]' }

foreach ($g in $lab.groups) {
    $scope = if ($g.scope) { $g.scope } else { 'Global' }
    New-ADGroup -Name $g.name -SamAccountName (Get-GroupSam $g.name) -GroupScope $scope -Path $groupsDN
}
foreach ($g in $lab.groups) {
    foreach ($parent in $g.memberOf) { Add-ADGroupMember (Get-GroupSam $parent) -Members (Get-GroupSam $g.name) }
}
$bulk = foreach ($i in 1..$lab.bulkGroups.count) {
    $name = '{0}{1:d3}' -f $lab.bulkGroups.prefix, $i
    New-ADGroup -Name $name -SamAccountName $name -GroupScope Global -Path $groupsDN
    $name
}

foreach ($u in $lab.users) {
    $attributes = @{
        Name                 = $u.displayName
        DisplayName          = $u.displayName
        SamAccountName       = $u.sam
        AccountPassword      = $labPassword
        PasswordNeverExpires = $true
        Enabled              = -not $u.disabled
        Path                 = if ($u.outsideOU) { "CN=Users,$domainDN" } else { $usersDN }
    }
    if ($u.mail) { $attributes.EmailAddress = $u.mail }
    New-ADUser @attributes
    $groups = @($u.memberOf | ForEach-Object { Get-GroupSam $_ })
    if ($u.bulk) { $groups += $bulk }
    if ($groups) { Add-ADPrincipalGroupMembership $u.sam -MemberOf $groups }
}

# The gwim server runs as this account, so it owns the HTTP SPN. AES has to be
# asked for: the krb5multileg tests cannot use an RC4 service ticket.
New-ADUser -Name $lab.serviceAccount -SamAccountName $lab.serviceAccount -AccountPassword $labPassword -Enabled $true `
    -PasswordNeverExpires $true -Path "CN=Users,$domainDN" -ServicePrincipalNames "HTTP/$webFqdn" `
    -KerberosEncryptionType AES128, AES256

# Fail here, not in a test, if LDAPS has no trusted certificate.
Wait-Until 'LDAPS' -Seconds 120 {
    $tcp = New-Object Net.Sockets.TcpClient($dcFqdn, 636)
    try {
        $tls = New-Object Net.Security.SslStream($tcp.GetStream())
        $tls.AuthenticateAsClient($dcFqdn)
        $tls.IsAuthenticated
    } finally { $tcp.Dispose() }
}
Write-Output "$(@($lab.users).Count) users, $(@($lab.groups).Count + $lab.bulkGroups.count) groups and $($lab.serviceAccount) created"
