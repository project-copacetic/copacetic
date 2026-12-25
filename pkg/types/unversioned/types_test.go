package unversioned

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCombinedSummary_BothSet(t *testing.T) {
	m := &UpdateManifest{
		OSSummary:      &PatchSummary{Total: 10, Patched: 6, Skipped: 4},
		LibrarySummary: &PatchSummary{Total: 5, Patched: 3, Skipped: 2},
	}
	s := m.CombinedSummary()
	assert.NotNil(t, s)
	assert.Equal(t, 15, s.Total)
	assert.Equal(t, 9, s.Patched)
	assert.Equal(t, 6, s.Skipped)
}

func TestCombinedSummary_OnlyOS(t *testing.T) {
	m := &UpdateManifest{
		OSSummary: &PatchSummary{Total: 3, Patched: 2, Skipped: 1},
	}
	s := m.CombinedSummary()
	assert.NotNil(t, s)
	assert.Equal(t, 3, s.Total)
	assert.Equal(t, 2, s.Patched)
	assert.Equal(t, 1, s.Skipped)
}

func TestCombinedSummary_Neither(t *testing.T) {
	m := &UpdateManifest{}
	assert.Nil(t, m.CombinedSummary())
}

func TestCombinedSummaryAfterPatch(t *testing.T) {
	m := &UpdateManifest{
		OSSummary:      &PatchSummary{Total: 2, Patched: 2},
		LibrarySummary: &PatchSummary{Total: 6, Patched: 5, Skipped: 1},
	}
	validated := &UpdateManifest{
		OSUpdates:   make(UpdatePackages, 2),
		LangUpdates: make(LangUpdatePackages, 2),
	}
	assert.Equal(t, &PatchSummary{Total: 8, Patched: 4, Skipped: 4}, m.CombinedSummaryAfterPatch(validated))
	assert.Equal(t, &PatchSummary{Total: 8, Patched: 0, Skipped: 8}, m.CombinedSummaryAfterPatch(nil))

	validated.LangUpdates = make(LangUpdatePackages, 5)
	assert.Equal(t, m.CombinedSummary(), m.CombinedSummaryAfterPatch(validated))
	assert.Equal(t, 5, m.LibrarySummary.Patched, "the manifest's own summary is untouched")
	assert.Nil(t, (&UpdateManifest{}).CombinedSummaryAfterPatch(validated))
}

func TestHasFixes(t *testing.T) {
	fix, noFix := UpdatePackage{Name: "a", FixedVersion: "1.0.1"}, UpdatePackage{Name: "b"}
	assert.False(t, (&UpdateManifest{}).HasFixes())
	assert.False(t, (&UpdateManifest{OSUpdates: UpdatePackages{noFix}, LangUpdates: LangUpdatePackages{noFix}}).HasFixes())
	assert.True(t, (&UpdateManifest{LangUpdates: LangUpdatePackages{noFix, fix}}).HasFixes())
	assert.True(t, (&UpdateManifest{OSUpdates: UpdatePackages{fix}}).HasFixes())
}
