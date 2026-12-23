package models

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"hexbounty/cmd/installer/checker"
	"hexbounty/cmd/installer/files"
	"hexbounty/cmd/installer/state"
	"hexbounty/cmd/installer/wizard/controller"
	"hexbounty/cmd/installer/wizard/styles"
	"hexbounty/cmd/installer/wizard/window"
)

func TestMainMenu_LoadItems_HighlightsMaintenanceWhileAnUpdateWaits(t *testing.T) {
	upToDate := checker.CheckResult{
		WorkerImageExists: true, WorkerIsUpToDate: true,
		HexBountyInstalled: true, HexBountyIsUpToDate: true,
		InstallerIsUpToDate: true, UpdateServerAccessible: true,
	}

	for _, tc := range []struct {
		name   string
		update func(*checker.CheckResult)
		want   bool
	}{
		{"everything is up to date", func(*checker.CheckResult) {}, false},
		{"a newer worker image", func(c *checker.CheckResult) { c.WorkerIsUpToDate = false }, true},
		{"a newer stack", func(c *checker.CheckResult) { c.HexBountyIsUpToDate = false }, true},
		{"a newer installer", func(c *checker.CheckResult) { c.InstallerIsUpToDate = false }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			envPath := filepath.Join(t.TempDir(), ".env")
			if err := os.WriteFile(envPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			st, err := state.NewState(envPath)
			if err != nil {
				t.Fatal(err)
			}
			result := upToDate
			tc.update(&result)
			c := controller.NewController(st, files.NewFiles(), result)

			items := NewMainMenuHandler(c, styles.New(), window.New()).LoadItems()

			i := slices.IndexFunc(items, func(item ListItem) bool { return item.ID == MaintenanceScreen })
			if i < 0 {
				t.Fatal("maintenance is not offered")
			}
			if items[i].Highlighted != tc.want {
				t.Errorf("maintenance highlighted = %v, want %v", items[i].Highlighted, tc.want)
			}
		})
	}
}
