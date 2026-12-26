# Multi-leg Kerberos from Linux

These tests log in to a running gwim server with Kerberos from a client that is
not Windows, and make the login take more than one HTTP round trip. That
exercises the server's continuation path (a Negotiate exchange SSPI does not
finish in one leg) with real Kerberos, which ordinary clients never trigger.

This directory is its own Go module. Its Kerberos library,
[gokrb5](https://github.com/jcmturner/gokrb5), is a development-only
dependency: the `gwim` module's `go.mod` never requires this module, and no
gwim package imports it. Nothing here is built into a gwim program.

## How the extra legs are forced

A normal client puts its Kerberos AP-REQ in the first request (an *optimistic*
token) and is done in one leg. SPNEGO (RFC 4178) also lets a client offer its
mechanisms with no token, and protects a mechanism that was not the client's
first choice with a MIC exchange. The tests use both:

| Test | Client sends | Legs |
|---|---|---|
| `TestBaseline_OptimisticSingleLeg` | `[krb5]` + AP-REQ | 1: the usual login, to check the setup |
| `TestMultiLeg_NoOptimisticToken` | `[krb5]`, no token; then the AP-REQ | 2 |
| `TestMultiLeg_DecoyMechanismFirst` | `[decoy, krb5]`, no token; then the AP-REQ; then the client's mechListMIC | 2-3 |

`TestChannelBinding_Enforcement` checks the other half of channel binding:
that the server refuses what it must. The client builds the Kerberos
authenticator itself, so it can send any binding. Tell it the mode the server
runs with (`-server-channel-binding`, default `required`) and it expects:

| Client sends | `off` | `when-supported` | `required` |
|---|---|---|---|
| no bindings, as a client that predates them | accept | accept | refuse |
| no bindings, but claims binding support (`KERB_AP_OPTIONS_CBT`) | accept | refuse | refuse |
| bindings for another certificate, as a relayed login | accept | refuse | refuse |

Each case runs as a one-leg login and as a multi-leg one, so the
continuation path is checked too. A refusal must come on the leg that carried
the AP-REQ, with no AP-REP. The test first logs in with the correct binding as
a control, so a broken setup cannot pass as a refusal.

Every cell of this table has been confirmed against a gwim server on Windows
with an Active Directory domain controller (December 2026).

To cover every cell, restart the server with each `-channel-binding` mode and
run the test with the matching `-server-channel-binding`:

```sh
go test -tags integration -v -count=1 -run TestChannelBinding . -args \
    -server-url https://websrv.corp.example.com:8443/ -server-channel-binding when-supported
```

Two more tests try logins an attacker could attempt:

| Test | What it sends | Expected |
|---|---|---|
| `TestReplay_CapturedLoginRefused` | a Negotiate header the server has just accepted, again: on the same connection, and on a new one | refused. Channel binding cannot stop this - the replay reaches the same server, so its binding is correct - only Kerberos' replay check can |
| `TestWrongService_TicketForAnotherServiceRefused` | a valid ticket for another service (`-other-spn`, default `HOST/<first KDC in krb5.conf>`), one-leg and multi-leg | refused on the AP-REQ's leg, with no AP-REP |

Both first log in normally as a control. Run the replay test under each
server `-channel-binding` mode: gwim asks Windows for replay detection
explicitly only when binding is on, so `off` is the mode it tells you most
about.

Both have passed against a gwim server on Windows with an Active Directory
domain controller (December 2026), under `required` and `off`. Windows
refused replays in both modes, so its Kerberos replay check does not depend on
gwim requesting it. It refused the other service's ticket with
`KRB_AP_ERR_MODIFIED`, carried in a SPNEGO accept-incomplete reply, which the
test counts as a refusal.

The decoy is an OID under IANA's documentation enterprise number, which no
server implements. Each test checks that every leg used the same connection and
that the server's AP-REP decrypts and matches the authenticator (mutual
authentication). The decoy test also verifies the server's mechListMIC.

All three tests have passed against a gwim server on Windows, with an
Active Directory domain controller (December 2026). If a future Windows
release answers a request without an optimistic token differently, the test
fails with a log of each leg showing what came back.

## Setup

On the Linux machine:

1. A `krb5.conf` for the domain (`/etc/krb5.conf`, or `-krb5-conf`), and DNS
   that resolves the server's name.
2. A ticket in a **file** credential cache. gokrb5 cannot read KEYRING or KCM
   caches, which some distributions default to:

   ```sh
   export KRB5CCNAME=FILE:/tmp/krb5cc_gwim
   kinit alice@CORP.EXAMPLE.COM
   ```

3. AES Kerberos keys for the service account (the AD default). The MIC code
   implements RFC 4121 tokens, not RC4's older format.

On the server:

- Run an example server in Kerberos mode (`-use-ntlm=false`), reachable by its
  DNS name, e.g. the "machine sec-win-server" launch configuration.
- The SPN `HTTP/<server DNS name>` must belong to the account the server
  runs as (`setspn -S HTTP/websrv.corp.example.com CORP\svc-account`).
- `-channel-binding required` works: the tests send `tls-server-end-point`
  bindings unless `-channel-binding=false` is given.

## Running

The [Azure lab](../../docs/azure-testing.md) runs these tests from a Linux VM against a gwim server in each channel binding mode, with no setup on your part. To run them against your own domain:

```sh
cd integration_tests/krb5multileg
go test -tags integration -v -count=1 . -args \
    -server-url https://websrv.corp.example.com:8443/ \
    -ca-file /path/to/issuing-ca.pem
```

| Flag | Default |
|---|---|
| `-server-url` | none; without it the live tests skip |
| `-spn` | `HTTP/<host of -server-url>` |
| `-krb5-conf` | `$KRB5_CONFIG`, then `/etc/krb5.conf` (Windows: `%ProgramData%\MIT\Kerberos5\krb5.ini`) |
| `-ccache` | `$KRB5CCNAME`, then `/tmp/krb5cc_<uid>` (Windows: none) |
| `-ca-file` | system roots |
| `-insecure` | off; skips certificate verification |
| `-channel-binding` | on; with `false` the positive tests send no bindings |
| `-other-spn` | `HOST/<first KDC in krb5.conf>`; another service's principal, for `TestWrongService` |
| `-server-channel-binding` | `required`; the server's mode, which sets what `TestChannelBinding_Enforcement` expects |

### From PowerShell on Windows

The tests are pure Go and run on Windows too. gokrb5 does its own Kerberos,
so it cannot use the tickets Windows holds for your logon session: it needs a
file credential cache, written by a separate `kinit`, and a `krb5.ini`.

1. Get a `kinit` that writes file caches: [MIT Kerberos for
   Windows](https://web.mit.edu/kerberos/dist/) (`C:\Program Files\MIT\Kerberos\bin\kinit.exe`).
   The `kinit` of a Java JDK also writes file caches, but its cache format has
   not been tried with gokrb5.
2. Write a `krb5.ini` for the domain. The default location is
   `C:\ProgramData\MIT\Kerberos5\krb5.ini`; elsewhere, pass `-krb5-conf`.
3. Get a ticket into a file cache and run the tests:

   ```powershell
   $env:KRB5CCNAME = "FILE:C:\temp\krb5cc_gwim"
   & "C:\Program Files\MIT\Kerberos\bin\kinit.exe" alice@CORP.EXAMPLE.COM
   cd integration_tests\krb5multileg
   go test -tags integration -v -count=1 . -args `
       -server-url https://websrv.corp.example.com:8443/ `
       -krb5-conf C:\temp\krb5.ini
   ```

On Windows there is no default credential cache: set `KRB5CCNAME` or pass
`-ccache` (a plain `C:\...` path or `FILE:C:\...`). `-ca-file` is usually
unnecessary on Windows: Go checks certificates against the Windows root store,
which on a domain-joined machine already trusts the domain CA.

Because gokrb5 always speaks Kerberos, the client can even run on the server's
own machine: the loopback fallback to NTLM that rules out Windows' own client
there is a decision of Windows' SSPI client, which this test does not use.

`-v` logs each leg: what was sent, the status, the SPNEGO state and what the
server's token carried.

Without the tag, or without `-server-url`, `go test ./...` runs only the
offline tests: SPNEGO encoding checked against gokrb5's decoder, the channel
binding hash, and the AP-REP and mechListMIC handling against a simulated
server.

The Azure lab leaves these offline tests out with `-test.skip`, so its counts
include only tests that talk to a server. A new test that needs no server
should go in an untagged file and be added to the `offline` list in
`integration_tests/azure/scripts/run-linux.sh`.
