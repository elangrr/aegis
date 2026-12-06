package aegis

import (
	"strings"
	"testing"

	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/testutils/v0"
	"gno.land/p/nt/uassert/v0"
	"gno.land/p/nt/urequire/v0"
)

const validHashA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const validHashB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

func resetState() {
	latestByRealm = avl.NewTree()
	history = avl.NewTree()
	endorsements = avl.NewTree()
	disputes = avl.NewTree()
	totalAttestations = 0
}

func TestPublishAndGrades(cur realm, t *testing.T) {
	resetState()

	auditor := testutils.TestAddress("auditor1")
	testing.SetRealm(testing.NewUserRealm(auditor))

	cases := []struct {
		realmPath string
		score     int
		grade     string
	}{
		{"gno.land/r/demo/alpha", 95, "A"},
		{"gno.land/r/demo/beta", 85, "B"},
		{"gno.land/r/demo/gamma", 72, "C"},
		{"gno.land/r/demo/delta", 60, "D"},
		{"gno.land/r/demo/epsilon", 40, "F"},
		{"gno.land/p/demo/pkglib", 90, "A"},
	}

	for i, tc := range cases {
		id := Publish(cross(cur), tc.realmPath, validHashA, tc.score, 0, 1, 2, 3, 4, "v0.1.0")
		urequire.Equal(t, uint64(i+1), id)

		jsonOut := GetLatest(tc.realmPath)
		uassert.True(t, strings.Contains(jsonOut, `"realm_path":"`+tc.realmPath+`"`))
		uassert.True(t, strings.Contains(jsonOut, `"grade":"`+tc.grade+`"`))
		uassert.True(t, strings.Contains(jsonOut, `"auditor":"`+auditor.String()+`"`))
	}

	uassert.Equal(t, len(cases), Count())
	uassert.Equal(t, len(cases), HistoryCount())

	// Publishing a newer attestation for an existing realm updates latest and appends history.
	id2 := Publish(cross(cur), "gno.land/r/demo/epsilon/", strings.ToUpper(validHashB), 100, 0, 0, 0, 0, 0, "v0.2.0")
	urequire.Equal(t, uint64(len(cases)+1), id2)
	uassert.Equal(t, len(cases), Count())
	uassert.Equal(t, len(cases)+1, HistoryCount())

	latest := GetLatest("gno.land/r/demo/epsilon")
	uassert.True(t, strings.Contains(latest, `"grade":"A"`))
	uassert.True(t, strings.Contains(latest, `"source_hash":"`+validHashB+`"`))
	uassert.True(t, strings.Contains(latest, `"aegis_version":"v0.2.0"`))

	// Missing realm returns empty string.
	uassert.Equal(t, "", GetLatest("gno.land/r/demo/nonexistent"))
}

func TestPublishValidationPanics(cur realm, t *testing.T) {
	resetState()

	auditor := testutils.TestAddress("auditor2")
	testing.SetRealm(testing.NewUserRealm(auditor))

	urequire.AbortsContains(t, cur, "realmPath must not be empty", func() {
		Publish(cross(cur), "", validHashA, 90, 0, 0, 0, 0, 0, "v0.1.0")
	})
	urequire.AbortsContains(t, cur, "realmPath must start with", func() {
		Publish(cross(cur), "example.com/r/demo/foo", validHashA, 90, 0, 0, 0, 0, 0, "v0.1.0")
	})
	urequire.AbortsContains(t, cur, "must not contain '..'", func() {
		Publish(cross(cur), "gno.land/r/demo/../evil", validHashA, 90, 0, 0, 0, 0, 0, "v0.1.0")
	})
	urequire.AbortsContains(t, cur, "64-character hex", func() {
		Publish(cross(cur), "gno.land/r/demo/foo", "abcd", 90, 0, 0, 0, 0, 0, "v0.1.0")
	})
	urequire.AbortsContains(t, cur, "hexadecimal characters", func() {
		badHash := strings.Repeat("z", 64)
		Publish(cross(cur), "gno.land/r/demo/foo", badHash, 90, 0, 0, 0, 0, 0, "v0.1.0")
	})
	urequire.AbortsContains(t, cur, "score must be between 0 and 100", func() {
		Publish(cross(cur), "gno.land/r/demo/foo", validHashA, -1, 0, 0, 0, 0, 0, "v0.1.0")
	})
	urequire.AbortsContains(t, cur, "score must be between 0 and 100", func() {
		Publish(cross(cur), "gno.land/r/demo/foo", validHashA, 101, 0, 0, 0, 0, 0, "v0.1.0")
	})
	urequire.AbortsContains(t, cur, "finding counts must be non-negative", func() {
		Publish(cross(cur), "gno.land/r/demo/foo", validHashA, 80, -1, 0, 0, 0, 0, "v0.1.0")
	})
	urequire.AbortsContains(t, cur, "aegisVersion must not be empty", func() {
		Publish(cross(cur), "gno.land/r/demo/foo", validHashA, 80, 0, 0, 0, 0, 0, "   ")
	})
}

func TestEndorseAndDispute(cur realm, t *testing.T) {
	resetState()

	auditor := testutils.TestAddress("auditor")
	alice := testutils.TestAddress("alice")
	bob := testutils.TestAddress("bob")

	testing.SetRealm(testing.NewUserRealm(auditor))
	Publish(cross(cur), "gno.land/r/demo/boards", validHashA, 92, 0, 0, 1, 2, 0, "v0.1.0")

	// Auditor cannot self-endorse.
	urequire.AbortsContains(t, cur, "auditor cannot endorse own attestation", func() {
		Endorse(cross(cur), "gno.land/r/demo/boards")
	})

	// Alice endorses successfully.
	testing.SetRealm(testing.NewUserRealm(alice))
	Endorse(cross(cur), "gno.land/r/demo/boards")

	// Duplicate endorsement by Alice is rejected.
	urequire.AbortsContains(t, cur, "already endorsed", func() {
		Endorse(cross(cur), "gno.land/r/demo/boards")
	})

	// Missing realm endorsement fails.
	urequire.AbortsContains(t, cur, "no attestation found", func() {
		Endorse(cross(cur), "gno.land/r/demo/unknown")
	})

	// Bob disputes: empty and overlong reasons are rejected.
	testing.SetRealm(testing.NewUserRealm(bob))
	urequire.AbortsContains(t, cur, "dispute reason must not be empty", func() {
		Dispute(cross(cur), "gno.land/r/demo/boards", "   ")
	})
	urequire.AbortsContains(t, cur, "exceeds maximum length", func() {
		Dispute(cross(cur), "gno.land/r/demo/boards", strings.Repeat("x", maxDisputeReasonLen+1))
	})

	// Valid dispute by Bob succeeds.
	Dispute(cross(cur), "gno.land/r/demo/boards", "Missed reentrancy edge case in withdraw")

	// Duplicate dispute by Bob is rejected.
	urequire.AbortsContains(t, cur, "already disputed", func() {
		Dispute(cross(cur), "gno.land/r/demo/boards", "Second dispute attempt")
	})

	latest := GetLatest("gno.land/r/demo/boards")
	uassert.True(t, strings.Contains(latest, `"endorsements":1`))
	uassert.True(t, strings.Contains(latest, `"disputes":1`))
}

func TestRenderScoreboardAndDetail(cur realm, t *testing.T) {
	resetState()

	// Empty scoreboard renders cleanly.
	empty := Render("")
	uassert.True(t, strings.Contains(empty, "# Aegis On-Chain Audit Registry"))
	uassert.True(t, strings.Contains(empty, "No audit attestations have been published yet"))

	// Missing realm detail renders cleanly without panicking.
	missing := Render("gno.land/r/demo/missing")
	uassert.True(t, strings.Contains(missing, "No attestation found"))
	uassert.True(t, strings.Contains(missing, "gno.land/r/demo/missing"))

	auditor := testutils.TestAddress("auditor")
	alice := testutils.TestAddress("alice")

	testing.SetRealm(testing.NewUserRealm(auditor))
	Publish(cross(cur), "gno.land/r/demo/boards", validHashA, 94, 0, 0, 1, 1, 2, "v0.1.0")
	Publish(cross(cur), "gno.land/r/demo/vault", validHashB, 65, 1, 2, 0, 0, 0, "v0.1.0")

	testing.SetRealm(testing.NewUserRealm(alice))
	Endorse(cross(cur), "gno.land/r/demo/boards")

	home := Render("")
	uassert.True(t, strings.Contains(home, "**Audited Realms:** 2"))
	uassert.True(t, strings.Contains(home, "[gno.land/r/demo/boards](/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis:gno.land/r/demo/boards)"))
	uassert.True(t, strings.Contains(home, "[gno.land/r/demo/vault](/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis:gno.land/r/demo/vault)"))
	uassert.True(t, strings.Contains(home, "**A**"))
	uassert.True(t, strings.Contains(home, "**D**"))
	uassert.True(t, strings.Contains(home, "+1 / -0"))

	detail := Render("gno.land/r/demo/boards")
	uassert.True(t, strings.Contains(detail, "# Aegis Audit Report: `gno.land/r/demo/boards`"))
	uassert.True(t, strings.Contains(detail, "**Grade:** **A**"))
	uassert.True(t, strings.Contains(detail, "**Score:** **94/100**"))
	uassert.True(t, strings.Contains(detail, validHashA))
	uassert.True(t, strings.Contains(detail, "1 endorsements / 0 disputes"))
	uassert.True(t, strings.Contains(detail, "[Back to Aegis Scoreboard](/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis)"))
}
