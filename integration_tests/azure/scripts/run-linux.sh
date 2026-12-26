#!/bin/bash
# lnx01: run krb5multileg against each channel binding mode, with a ticket from
# kinit. CONFIG is the same base64 JSON the Windows scripts get.
set -euo pipefail
export HOME=/root
cloud-init status --wait >/dev/null || true
for tool in kinit jq; do
  command -v $tool >/dev/null || { echo "FAILED: cloud-init did not install $tool"; exit 1; }
done

cfg=$(base64 -d <<<"${CONFIG:-${1:-}}")
get() { jq -r ".$1" <<<"$cfg"; }
url=$(get containerUrl) sas=$(get sas) password=$(get password) dc_ip=$(get dcIp) web_ip=$(get webIp)
fetch() { curl -fsS --retry 5 -o "$2" "$url/$1?$sas"; }

mkdir -p /opt/gwim && cd /opt/gwim
fetch directory.json directory.json
fetch pki/root.pem root.pem
fetch bin/krb5multileg.test krb5multileg.test
chmod +x krb5multileg.test

domain=$(jq -r .domain directory.json)
realm=${domain^^}
grep -q "dc01.$domain" /etc/hosts || printf '%s dc01.%s\n%s web01.%s\n' "$dc_ip" "$domain" "$web_ip" "$domain" >>/etc/hosts

cat >krb5.conf <<EOF
[libdefaults]
  default_realm = $realm
  dns_lookup_kdc = false
  dns_lookup_realm = false
  dns_canonicalize_hostname = false
  rdns = false
  udp_preference_limit = 1

[realms]
  $realm = {
    kdc = dc01.$domain
  }

[domain_realm]
  .$domain = $realm
  $domain = $realm
EOF
export KRB5_CONFIG=$PWD/krb5.conf KRB5CCNAME=FILE:$PWD/ccache
kinit "alice@$realm" <<<"$password" >/dev/null

# These tests need no server: they check the client's own encoding and crypto
# with simulated tokens. go.yml runs them on every push, so leave them out here
# and let "passed" count only tests that talk to the lab. A new live test runs
# without any change to this list.
offline='^(TestAcceptResponse_ChecksAPRep|TestAcceptResponse_RefusesForgedAPRep|TestMechListMIC_BothDirections|TestAPReq_AssertsBinding|TestNegTokenInit_ParsesWithGokrb5|TestNegTokenResp_RoundTrip|TestKRB5MechToken_RoundTrip|TestChannelBindingHash|TestTLSServerEndPoint_UsesSHA256ForSHA1)$'

failed=0
run() { # port mode
  local log="multileg-$2.log" code=0 verdict=PASS passes skips
  ./krb5multileg.test -test.v -test.count=1 -test.skip "$offline" -server-url "https://web01.$domain:$1/" \
    -ca-file root.pem -server-channel-binding "$2" >"$log" 2>&1 || code=$?
  passes=$(grep -c -- '--- PASS' "$log" || true)
  skips=$(grep -c -- '--- SKIP' "$log" || true)
  if [[ $code != 0 || $skips != 0 || $passes == 0 ]]; then verdict=FAIL failed=1; fi
  printf '%s %-24s passed=%s skipped=%s exit=%s\n' "$verdict" "multileg-$2" "$passes" "$skips" "$code"
  curl -fsS -X PUT -H 'x-ms-blob-type: BlockBlob' --data-binary @"$log" "$url/results/$log?$sas"
}
run 8443 required
run 8444 when-supported
run 8445 off
exit $failed
