// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import "strings"

// NormalizeUsername normalizes a username by stripping domain/realm suffixes
// and prefixes, and converting it to lowercase.
// It handles:
// - Kerberos/UPN formats: "user@REALM.COM" -> "user"
// - NTLM/NetBIOS formats: "DOMAIN\user" -> "user"
func NormalizeUsername(username string) string {
	_, user := SplitPrincipal(username)
	return user
}

// SplitPrincipal splits the principal name SSPI reports for a client into its
// domain (or realm) and user parts, both lower-cased. It handles:
// - Kerberos/UPN formats: "user@REALM.COM" -> ("realm.com", "user")
// - NTLM/NetBIOS formats: "DOMAIN\user" -> ("domain", "user")
// A bare name yields an empty domain.
func SplitPrincipal(name string) (domain, user string) {
	if i := strings.Index(name, "@"); i >= 0 {
		user, domain = name[:i], name[i+1:]
	} else if i := strings.LastIndex(name, "\\"); i >= 0 {
		domain, user = name[:i], name[i+1:]
	} else {
		user = name
	}
	return strings.ToLower(domain), strings.ToLower(user)
}
