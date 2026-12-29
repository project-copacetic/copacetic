package pkgmgr

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/opencontainers/go-digest"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/mocks"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

const testUpdatesAppliedMarker = "/tmp/updates_applied.txt"

// updateAllFlows are the update paths that decide from a marker file whether
// there is anything to update.
var updateAllFlows = []struct {
	name         string
	marker       string
	solvesBefore int // solves that precede the step that writes the marker
	run          func(config *buildkit.Config, ignoreErrors bool) error
}{
	{"apk", rpmUpdatesMarker, 0, func(config *buildkit.Config, ignoreErrors bool) error {
		_, _, err := (&apkManager{config: config}).upgradePackages(context.Background(), nil, ignoreErrors)
		return err
	}},
	{"dpkg", rpmUpdatesMarker, 0, func(config *buildkit.Config, ignoreErrors bool) error {
		_, _, err := (&dpkgManager{config: config}).installUpdates(context.Background(), nil, ignoreErrors)
		return err
	}},
	{"pacman", rpmUpdatesMarker, 0, func(config *buildkit.Config, ignoreErrors bool) error {
		_, _, err := (&pacmanManager{config: config}).upgradePackages(context.Background(), nil, ignoreErrors)
		return err
	}},
	{"dnf", rpmUpdatesMarker, 0, func(config *buildkit.Config, ignoreErrors bool) error {
		rm := &rpmManager{config: config, rpmTools: rpmToolPaths{"dnf": "/usr/bin/dnf"}}
		_, _, err := rm.installUpdates(context.Background(), nil, ignoreErrors)
		return err
	}},
	{"rpm distroless", rpmUpdatesMarker, 2, func(config *buildkit.Config, ignoreErrors bool) error {
		rm := &rpmManager{config: config, osType: utils.OSTypeAzureLinux, osVersion: "3.0"}
		_, _, err := rm.unpackAndMergeUpdates(context.Background(), nil, "tool:image", testLinuxPlatform(), ignoreErrors)
		return err
	}},
	{"zypper", testUpdatesAppliedMarker, 1, func(config *buildkit.Config, ignoreErrors bool) error {
		rm := &rpmManager{config: config, osType: utils.OSTypeSLES, osVersion: "15.7"}
		_, _, err := rm.zypperChrootInstallUpdates(context.Background(), nil, "tool:image", testLinuxPlatform(), ignoreErrors)
		return err
	}},
	{"dnf chroot", testUpdatesAppliedMarker, 1, func(config *buildkit.Config, ignoreErrors bool) error {
		rm := &rpmManager{config: config, osType: utils.OSTypeRocky, osVersion: "9.9"}
		_, _, err := rm.dnfChrootInstallUpdates(context.Background(), nil, "tool:image", testLinuxPlatform(), ignoreErrors)
		return err
	}},
}

func testLinuxPlatform() *ocispecs.Platform {
	return &ocispecs.Platform{OS: "linux", Architecture: "amd64"}
}

func readOf(path string) interface{} {
	return mock.MatchedBy(func(req gwclient.ReadRequest) bool { return req.Filename == path })
}

// Only a missing marker means there is nothing to update. A step that failed,
// for example because a repository is unreachable, has to surface its error.
func TestUpdateAllFailureIsNotUpToDate(t *testing.T) {
	for _, flow := range updateAllFlows {
		t.Run(flow.name, func(t *testing.T) {
			newClient := func(markerErr, solveErr error) *mocks.MockGWClient {
				ref := new(mocks.MockReference)
				ref.On("ReadFile", mock.Anything, readOf("/applications.txt")).Return([]byte("tdnf"), nil).Maybe()
				ref.On("ReadFile", mock.Anything, readOf(flow.marker)).Return([]byte(nil), markerErr).Maybe()
				result := &gwclient.Result{}
				result.SetRef(ref)
				client := new(mocks.MockGWClient)
				if solveErr != nil {
					if flow.solvesBefore > 0 {
						client.On("Solve", mock.Anything, mock.Anything).Return(result, nil).Times(flow.solvesBefore)
					}
					client.On("Solve", mock.Anything, mock.Anything).Return((*gwclient.Result)(nil), solveErr)
				} else {
					client.On("Solve", mock.Anything, mock.Anything).Return(result, nil)
				}
				return client
			}
			run := func(client *mocks.MockGWClient) error {
				return flow.run(&buildkit.Config{Client: client, ImageState: llb.Scratch()}, false)
			}

			err := run(newClient(errors.New("open "+flow.marker+": no such file or directory"), nil))
			require.ErrorIs(t, err, types.ErrNoUpdatesFound)

			// The text of a failed command can name the marker as well.
			solveErr := errors.New("process \"touch " + flow.marker + "\": exit code: 1: mirror not found")
			err = run(newClient(nil, solveErr))
			require.ErrorIs(t, err, solveErr)
			require.NotErrorIs(t, err, types.ErrNoUpdatesFound)

			readErr := errors.New("connection reset")
			err = run(newClient(readErr, nil))
			require.ErrorIs(t, err, readErr)
			require.NotErrorIs(t, err, types.ErrNoUpdatesFound)
		})
	}
}

// solvedCommands returns every command that was part of a solve on client.
func solvedCommands(t *testing.T, client *mocks.MockGWClient) []*pb.ExecOp {
	t.Helper()
	var commands []*pb.ExecOp
	for i := range client.Calls {
		if client.Calls[i].Method != "Solve" {
			continue
		}
		request, ok := client.Calls[i].Arguments.Get(1).(gwclient.SolveRequest)
		require.True(t, ok)
		for _, raw := range request.Definition.Def {
			var op pb.Op
			require.NoError(t, op.Unmarshal(raw))
			if command := op.GetExec(); command != nil {
				commands = append(commands, command)
			}
		}
	}
	return commands
}

func findCommand(t *testing.T, commands []*pb.ExecOp, text string) *pb.ExecOp {
	t.Helper()
	for i := len(commands) - 1; i >= 0; i-- {
		if strings.Contains(strings.Join(commands[i].Meta.Args, " "), text) {
			return commands[i]
		}
	}
	require.Failf(t, "command not found", "no command contains %q", text)
	return nil
}

// runCommand runs a build step's shell script on the host. stubs maps the
// commands it calls to shell scripts. The container paths that Copa writes to
// are moved below root, which is also the working directory.
func runCommand(t *testing.T, command *pb.ExecOp, root string, stubs map[string]string) (string, error) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	require.NoError(t, err)
	bin := t.TempDir()
	for name, script := range stubs {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700)) //nolint:gosec // test executable
	}
	for _, dir := range []string{"tmp", "copa-out"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0o700))
	}
	relocate := strings.NewReplacer(
		"/tmp/", root+"/tmp/",
		"/updates.", root+"/updates.",
		resultsPath+"/", root+resultsPath+"/",
		"/usr/bin/", "",
	).Replace

	cmd := exec.Command(bash, "-c", relocate(command.Meta.Args[len(command.Meta.Args)-1]))
	cmd.Dir = root
	cmd.Env = append(cmd.Env, "PATH="+bin+":"+os.Getenv("PATH"), "ROOT="+root)
	for _, env := range command.Meta.Env {
		if !strings.HasPrefix(env, "PATH=") {
			cmd.Env = append(cmd.Env, relocate(env))
		}
	}
	output, err := cmd.CombinedOutput()
	return string(output), err
}

// updateAllClient answers every solve and has marker, but no failure log
// unless failureLog is set.
func updateAllClient(marker, failureLogPath, failureLog string) *mocks.MockGWClient {
	ref := new(mocks.MockReference)
	if failureLog == "" {
		ref.On("ReadFile", mock.Anything, readOf(failureLogPath)).
			Return([]byte(nil), errors.New("open "+failureLogPath+": no such file or directory")).Maybe()
	} else {
		ref.On("ReadFile", mock.Anything, readOf(failureLogPath)).Return([]byte(failureLog), nil).Maybe()
	}
	ref.On("ReadFile", mock.Anything, readOf(marker)).Return([]byte(nil), nil).Maybe()
	ref.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("tdnf"), nil).Maybe()
	result := &gwclient.Result{}
	result.SetRef(ref)
	client := new(mocks.MockGWClient)
	client.On("Solve", mock.Anything, mock.Anything).Return(result, nil)
	return client
}

// With --ignore-errors a failed upgrade is reported, not swallowed.
func TestUpdateAllWarnsAboutIgnoredFailure(t *testing.T) {
	for _, flow := range updateAllFlows {
		t.Run(flow.name, func(t *testing.T) {
			logPath := ignoredFailureLog
			if flow.solvesBefore > 0 {
				logPath = rpmIgnoredFailureLogPath
			}
			for _, failure := range []string{"", "exit status 1\nmirror is down\n"} {
				logs := logtest.NewGlobal()
				client := updateAllClient(flow.marker, logPath, failure)
				require.NoError(t, flow.run(&buildkit.Config{Client: client, ImageState: llb.Scratch()}, true))

				warned := false
				for _, entry := range logs.AllEntries() {
					warned = warned || (entry.Level == logrus.WarnLevel && strings.Contains(entry.Message, "mirror is down"))
				}
				assert.Equal(t, failure != "", warned)
				logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{})
			}
		})
	}
}

// The log of an ignored failure is written to a mount, not to the image.
func TestUpgradeAllKeepsFailureLogOutOfImage(t *testing.T) {
	const failing = "echo unpacking; echo broken >&2; false"
	before := llb.Scratch()

	client := updateAllClient("", ignoredFailureLog, "")
	_, err := upgradeAll(t.Context(), client, &before, failing, true)
	require.NoError(t, err)
	command := findCommand(t, solvedCommands(t, client), failing)
	mounts := map[string]bool{}
	for _, m := range command.Mounts {
		mounts[m.Dest] = true
	}
	assert.True(t, mounts[resultsPath])

	root := t.TempDir()
	output, err := runCommand(t, command, root, nil)
	require.NoError(t, err, output)
	logged, err := os.ReadFile(filepath.Join(root, resultsPath, ignoredFailureLog))
	require.NoError(t, err)
	assert.Equal(t, "exit status 1\nunpacking\nbroken\n", string(logged))
	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	assert.Len(t, entries, 2, "only the relocated mount points may exist")

	client = updateAllClient("", ignoredFailureLog, "")
	_, err = upgradeAll(t.Context(), client, &before, "echo ok", true)
	require.NoError(t, err)
	root = t.TempDir()
	output, err = runCommand(t, findCommand(t, solvedCommands(t, client), "echo ok"), root, nil)
	require.NoError(t, err, output)
	assert.NoFileExists(t, filepath.Join(root, resultsPath, ignoredFailureLog))

	// Without --ignore-errors the step itself fails.
	state, err := upgradeAll(t.Context(), nil, &before, failing, false)
	require.NoError(t, err)
	def, err := state.Marshal(t.Context())
	require.NoError(t, err)
	var op pb.Op
	require.NoError(t, op.Unmarshal(def.Def[0]))
	_, err = runCommand(t, op.GetExec(), t.TempDir(), nil)
	require.Error(t, err)
}

func TestCheckUpdatesCmd(t *testing.T) {
	const tdnfSkipped = `echo "Error: Failed to synchronize cache for repo 'base'" >&2; exit 0`
	tests := []struct {
		name    string
		refresh string // what clean or makecache does
		check   string // what check-update does
		strict  string // what it does when repositories may not be skipped
		tdnf    bool
		updates bool
		fails   bool
	}{
		{name: "no updates", check: "exit 0", strict: "exit 0"},
		{name: "updates", check: "echo curl; exit 100", updates: true},
		{name: "failure", check: "echo 'repo is down' >&2; exit 1", fails: true},
		{name: "failure that prints to stdout", check: "echo 'repo is down'; exit 1", fails: true},
		{name: "missing tool", check: "exit 127", fails: true},
		{name: "repository skipped", check: "exit 0", strict: "exit 1", fails: true},
		{name: "repository back for the strict check", check: "exit 0", strict: "echo curl; exit 100", updates: true},
		{name: "repository skipped, updates in another", check: "echo curl; exit 100", strict: "exit 1", updates: true},
		{name: "tdnf without updates", check: "exit 0", tdnf: true},
		{name: "tdnf lists updates and exits with 0", check: "echo curl; exit 0", tdnf: true, updates: true},
		{name: "tdnf repository skipped", check: tdnfSkipped, tdnf: true, fails: true},
		{name: "tdnf repository skipped, updates in another", check: "echo curl; " + tdnfSkipped, tdnf: true, updates: true},
		{name: "tdnf failure", check: "exit 243", tdnf: true, fails: true},
		{name: "clean failure", refresh: `case "$*" in clean*) exit 1;; esac`, check: "exit 0", strict: "exit 0", fails: true},
		{name: "makecache failure", refresh: `case "$*" in makecache*) exit 1;; esac`, check: "exit 0", strict: "exit 0", fails: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := tt.refresh + "\ncase \"$*\" in\n*skip_if_unavailable=0*check-update*) " + tt.strict + ";;\n*check-update*) " + tt.check + ";;\nesac"
			command := &pb.ExecOp{Meta: &pb.Meta{Args: []string{checkUpdatesCmd("/usr/bin/tool", "--refresh -y", tt.tdnf)}}}
			root := t.TempDir()
			output, err := runCommand(t, command, root, map[string]string{"tool": script})
			assert.Equal(t, tt.fails, err != nil, output)
			_, statErr := os.Stat(filepath.Join(root, rpmUpdatesMarker))
			assert.Equal(t, tt.updates, statErr == nil, output)
		})
	}
}

func TestRPMDistrolessInstallCommand(t *testing.T) {
	const names = "python3.12 aspnetcore-runtime-8.0 glibc"
	// tdnf fails for one package in the middle of the list.
	stubs := map[string]string{
		"rpm": "exit 0",
		"tdnf": `for package; do :; done
echo "$package" >> "$ROOT/installed"
if [ "$package" = aspnetcore-runtime-8.0 ]; then echo "cannot install $package"; exit 243; fi`,
	}
	for _, tt := range []struct {
		name         string
		updateAll    bool
		ignoreErrors bool
	}{
		{"report", false, false},
		{"report, ignore errors", false, true},
		{"update all", true, false},
		{"update all, ignore errors", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var updates unversioned.UpdatePackages
			if !tt.updateAll {
				for _, name := range strings.Fields(names) {
					updates = append(updates, unversioned.UpdatePackage{Name: name, FixedVersion: "1"})
				}
			}
			client := updateAllClient(rpmUpdatesMarker, rpmIgnoredFailureLogPath, "")
			rm := &rpmManager{
				config:    &buildkit.Config{Client: client, ImageState: llb.Scratch()},
				osType:    utils.OSTypeAzureLinux,
				osVersion: "3.0",
			}
			_, _, err := rm.unpackAndMergeUpdates(t.Context(), updates, "tool:image", testLinuxPlatform(), tt.ignoreErrors)
			require.NoError(t, err)

			root := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(root, "packages.txt"), []byte(names+"\n"), 0o600))
			output, err := runCommand(t, findCommand(t, solvedCommands(t, client), "for package in $packages"), root, stubs)
			installed, readErr := os.ReadFile(filepath.Join(root, "installed"))
			require.NoError(t, readErr, output)
			if tt.ignoreErrors {
				require.NoError(t, err, output)
				assert.Equal(t, strings.Fields(names), strings.Fields(string(installed)))
			} else {
				var exitErr *exec.ExitError
				require.ErrorAs(t, err, &exitErr, output)
				assert.Equal(t, 243, exitErr.ExitCode())
				assert.Equal(t, []string{"python3.12", "aspnetcore-runtime-8.0"}, strings.Fields(string(installed)))
			}

			logged, err := os.ReadFile(filepath.Join(root, rpmIgnoredFailureLogPath))
			if tt.updateAll && tt.ignoreErrors {
				require.NoError(t, err)
				assert.Contains(t, string(logged), "cannot install aspnetcore-runtime-8.0")
			} else {
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}

func TestRPMChrootUpdateCommand(t *testing.T) {
	const nothing = "echo 'Nothing to do.'"
	tests := []struct {
		name         string
		upgrade      string
		strictCheck  string // dnf only: check-update when repositories may not be skipped
		ignoreErrors bool
		updated      bool
		fails        bool
		logged       bool
		dnfOnly      bool
	}{
		{name: "updated", upgrade: "echo Complete", updated: true},
		{name: "nothing to do", upgrade: nothing},
		{name: "failure", upgrade: "echo down; exit 4", fails: true},
		{name: "failure with nothing to do", upgrade: nothing + "; exit 106", fails: true},
		{name: "ignored failure", upgrade: "echo down; exit 4", ignoreErrors: true, updated: true, logged: true},
		{name: "ignored failure with nothing to do", upgrade: nothing + "; exit 106", ignoreErrors: true, updated: true, logged: true},
		{name: "repository skipped", upgrade: nothing, strictCheck: "exit 1", fails: true, dnfOnly: true},
		{name: "ignored skipped repository", upgrade: nothing, strictCheck: "exit 1", ignoreErrors: true, updated: true, logged: true, dnfOnly: true},
		{name: "updates that cannot be installed", upgrade: nothing, strictCheck: "echo curl; exit 100", fails: true, dnfOnly: true},
		{name: "ignored updates that cannot be installed", upgrade: nothing, strictCheck: "exit 100", ignoreErrors: true, updated: true, logged: true, dnfOnly: true},
		{name: "every repository is current", upgrade: nothing, strictCheck: "exit 0", dnfOnly: true},
	}
	for _, tool := range []string{"zypper", "dnf"} {
		for _, tt := range tests {
			if tt.dnfOnly && tool != "dnf" {
				continue
			}
			t.Run(tool+"/"+tt.name, func(t *testing.T) {
				client := updateAllClient(testUpdatesAppliedMarker, rpmIgnoredFailureLogPath, "")
				rm := &rpmManager{config: &buildkit.Config{Client: client, ImageState: llb.Scratch()}, osVersion: "9.9"}
				var err error
				if tool == "dnf" {
					_, _, err = rm.dnfChrootInstallUpdates(t.Context(), nil, "tool:image", testLinuxPlatform(), tt.ignoreErrors)
				} else {
					_, _, err = rm.zypperChrootInstallUpdates(t.Context(), nil, "tool:image", testLinuxPlatform(), tt.ignoreErrors)
				}
				require.NoError(t, err)

				root := t.TempDir()
				rpmDB := filepath.Join(root, "tmp/rootfs/var/lib/rpm")
				require.NoError(t, os.MkdirAll(rpmDB, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(rpmDB, rpmSQLLiteDB), nil, 0o600))
				refresh := "" // of the metadata that the image can contain
				if tool == "dnf" {
					refresh = "case \" $* \" in *\" clean \"*|*\" --refresh \"*) ;; *) echo stale metadata; exit 9;; esac\n"
				}
				stubs := map[string]string{
					"rpm": "exit 0",
					tool: refresh + "case \" $* \" in\n*skip_if_unavailable=0*check-update*) " + tt.strictCheck +
						";;\n*\" up \"*|*\" upgrade \"*) " + tt.upgrade + ";;\nesac",
				}
				output, err := runCommand(t, findCommand(t, solvedCommands(t, client), "COPA_CHROOT_DIR"), root, stubs)
				assert.Equal(t, tt.fails, err != nil, output)
				_, statErr := os.Stat(filepath.Join(root, testUpdatesAppliedMarker))
				assert.Equal(t, tt.updated, statErr == nil, output)
				_, statErr = os.Stat(filepath.Join(root, rpmIgnoredFailureLogPath))
				assert.Equal(t, tt.logged, statErr == nil, output)
			})
		}
	}
}

// apt-get update succeeds when it cannot reach a repository, so an image
// without upgrades is only current if a strict update succeeds.
func TestAptCheckFailsWhenRepositoriesAreUnavailable(t *testing.T) {
	for _, tt := range []struct {
		name    string
		upgrade string
		update  string
		updates bool
		fails   bool
	}{
		{name: "upgrades", upgrade: "echo 'Inst curl'", update: "exit 100", updates: true},
		{name: "no upgrades", update: "exit 0"},
		{name: "repository unavailable", update: "exit 100", fails: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := updateAllClient(rpmUpdatesMarker, ignoredFailureLog, "")
			dm := &dpkgManager{config: &buildkit.Config{Client: client, ImageState: llb.Scratch()}}
			_, _, err := dm.installUpdates(t.Context(), nil, false)
			require.NoError(t, err)

			root := t.TempDir()
			output, err := runCommand(t, findCommand(t, solvedCommands(t, client), "apt-get -s upgrade"), root, map[string]string{
				"apt-get": "case \"$*\" in\n*upgrade*) " + tt.upgrade + ";;\n*Error-Mode=any*update*) " + tt.update + ";;\nesac",
			})
			assert.Equal(t, tt.fails, err != nil, output)
			_, statErr := os.Stat(filepath.Join(root, rpmUpdatesMarker))
			assert.Equal(t, tt.updates, statErr == nil, output)
		})
	}
}

// A dated Amazon Linux 2023 release never receives updates.
func TestImageToolsUseTheLatestAmazonLinuxRelease(t *testing.T) {
	latest := func(tool string) string { return "DNF_VAR_releasever=latest " + tool + " --releasever=latest " }
	for _, tt := range []struct {
		osType, osVersion, tool string
		latest                  bool
	}{
		{utils.OSTypeAmazon, "2023", "dnf", true},
		{utils.OSTypeAmazon, "2023.6.20241010 (Amazon Linux)", "dnf", true},
		{utils.OSTypeAmazon, "2023", "microdnf", true},
		{utils.OSTypeAmazon, "2", "dnf", false},
		{utils.OSTypeRocky, "9.4", "dnf", false},
	} {
		t.Run(tt.osType+" "+tt.osVersion+" "+tt.tool, func(t *testing.T) {
			client := updateAllClient(rpmUpdatesMarker, "", "")
			rm := &rpmManager{
				config: &buildkit.Config{Client: client, ImageState: llb.Scratch()},
				osType: tt.osType, osVersion: tt.osVersion, rpmTools: rpmToolPaths{tt.tool: "/usr/bin/" + tt.tool},
			}
			state, _, err := rm.installUpdates(t.Context(), nil, false)
			require.NoError(t, err)
			tool := "/usr/bin/dnf"
			if tt.tool == "microdnf" {
				tool = "dnf" // installed for the check
			}
			check := findCommand(t, solvedCommands(t, client), "check-update").Meta.Args
			assert.Equal(t, tt.latest, strings.Contains(check[len(check)-1], latest(tool)+"-q check-update"))

			definition, err := state.Marshal(t.Context())
			require.NoError(t, err)
			var install []string
			uncached := false
			for _, raw := range definition.Def {
				var op pb.Op
				require.NoError(t, op.Unmarshal(raw))
				if command := op.GetExec(); command != nil && strings.HasPrefix(command.Meta.Args[len(command.Meta.Args)-1], "if ") {
					install = command.Meta.Args
					uncached = definition.Metadata[digest.FromBytes(raw)].IgnoreCache
				}
			}
			require.NotEmpty(t, install)
			assert.True(t, uncached, "a cached upgrade would miss updates published since")
			assert.Equal(t, tt.latest, strings.Contains(install[len(install)-1], latest("/usr/bin/"+tt.tool)))
		})
	}
}

// A failed upgrade fails the build. With --ignore-errors, what it installed stays, and
// the metadata cache is removed in both cases.
func TestImageToolUpgradeFailure(t *testing.T) {
	for _, tool := range []string{"dnf", "microdnf", "yum"} {
		for _, ignoreErrors := range []bool{false, true} {
			client := updateAllClient(rpmUpdatesMarker, ignoredFailureLog, "")
			rm := &rpmManager{config: &buildkit.Config{Client: client, ImageState: llb.Scratch()}, rpmTools: rpmToolPaths{tool: "/usr/bin/" + tool}}
			state, _, err := rm.installUpdates(t.Context(), nil, ignoreErrors)
			require.NoError(t, err)
			definition, err := state.Marshal(t.Context())
			require.NoError(t, err)
			var upgrade *pb.ExecOp
			for _, raw := range definition.Def {
				var op pb.Op
				require.NoError(t, op.Unmarshal(raw))
				if command := op.GetExec(); command != nil && strings.Contains(command.Meta.Args[len(command.Meta.Args)-1], "; else ") {
					upgrade = command
				}
			}
			require.NotNil(t, upgrade)
			root := t.TempDir()
			output, err := runCommand(t, upgrade, root, map[string]string{
				tool: `case "$*" in *clean*) touch cleaned;; *upgrade*|*update*) rm -f cleaned; echo conflict; exit 1;; esac`,
			})
			assert.Equal(t, ignoreErrors, err == nil, output)
			assert.FileExists(t, filepath.Join(root, "cleaned"))
			if ignoreErrors {
				logged, err := os.ReadFile(filepath.Join(root, resultsPath, ignoredFailureLog))
				require.NoError(t, err)
				assert.Contains(t, string(logged), "conflict")
			}
		}
	}
}

func TestExternalAptSelectionFailsWhenRepositoriesAreUnavailable(t *testing.T) {
	for _, tt := range []struct {
		name, selection, update string
		updates, fails          bool
	}{
		{name: "updates", selection: "touch $ROOT/updates.txt", update: "exit 100", updates: true},
		{name: "updates only after a strict refresh", selection: "[ ! -e $ROOT/refreshed ] || touch $ROOT/updates.txt", update: "touch $ROOT/refreshed", updates: true},
		{name: "no updates", update: "exit 0"},
		{name: "repository unavailable", update: "exit 100", fails: true},
		{name: "selection failed", selection: "exit 1", fails: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			command := &pb.ExecOp{Meta: &pb.Meta{Args: []string{strings.ReplaceAll(selectUpdatesCmd(), dpkgSelectUpdatesScriptPath, "select-updates")}}}
			output, err := runCommand(t, command, root, map[string]string{
				"select-updates": tt.selection,
				"apt-get":        "case \"$*\" in *Error-Mode=any*update*) " + tt.update + ";; esac",
			})
			assert.Equal(t, tt.fails, err != nil, output)
			_, statErr := os.Stat(filepath.Join(root, dpkgUpdatesMarkerPath))
			assert.Equal(t, tt.updates, statErr == nil, output)
		})
	}
}

// A query that fails is not the same as one that finds nothing.
func TestUpdateQueryFailureIsNotUpToDate(t *testing.T) {
	for _, tt := range []struct {
		tool, name, query string
		updates, fails    bool
	}{
		{tool: "pacman", name: "updates", query: "echo 'curl 1 -> 2'", updates: true},
		{tool: "pacman", name: "no updates", query: "exit 1"},
		{tool: "pacman", name: "no updates with a warning", query: "echo 'warning: directive not recognized' >&2; exit 1"},
		{tool: "pacman", name: "unreadable database", query: "echo \"error: could not read db 'core'\" >&2; exit 1", fails: true},
		{tool: "pacman", name: "killed", query: "kill -9 $$", fails: true},
		{tool: "pacman", name: "not found", query: "echo 'pacman: not found' >&2; exit 127", fails: true},
		{tool: "pacman", name: "missing database", query: "echo \"warning: database file for 'core' does not exist\" >&2; exit 1", fails: true},
		{tool: "apk", name: "updates", query: "echo 'curl-2 x86_64 {curl} (MIT) [upgradable from: curl-1]'", updates: true},
		{tool: "apk", name: "no updates", query: "echo 'curl-2 x86_64 {curl} (MIT) [installed]'"},
		{tool: "apk", name: "unreadable database", query: "echo 'ERROR: Unable to read database state' >&2; exit 99", fails: true},
	} {
		t.Run(tt.tool+"/"+tt.name, func(t *testing.T) {
			client := updateAllClient(rpmUpdatesMarker, ignoredFailureLog, "")
			config := &buildkit.Config{Client: client, ImageState: llb.Scratch()}
			var err error
			query := "pacman -Qu"
			if tt.tool == "apk" {
				query = "apk list"
				_, _, err = (&apkManager{config: config}).upgradePackages(t.Context(), nil, false)
			} else {
				_, _, err = (&pacmanManager{config: config}).upgradePackages(t.Context(), nil, false)
			}
			require.NoError(t, err)

			root := t.TempDir()
			output, err := runCommand(t, findCommand(t, solvedCommands(t, client), query), root, map[string]string{tt.tool: tt.query})
			assert.Equal(t, tt.fails, err != nil, output)
			_, statErr := os.Stat(filepath.Join(root, rpmUpdatesMarker))
			assert.Equal(t, tt.updates, statErr == nil, output)
		})
	}
}

func TestRPMDistrolessSelectionFailsWhenRepositoriesAreUnavailable(t *testing.T) {
	for _, tt := range []struct {
		name, installed, available, makecache string
		updates, fails                        bool
	}{
		{name: "updates", available: "2.0", makecache: "exit 1", updates: true},
		{name: "current with an epoch", installed: "1:1.0", available: "1:1.0", makecache: "exit 0"},
		{name: "epoch that tdnf does not print", installed: "1:1.0", available: "1.0", makecache: "exit 0"},
		{name: "newer epoch", available: "1:1.0", makecache: "exit 0", updates: true},
		{name: "current", available: "1.0", makecache: "echo Metadata cache created."},
		{name: "repository unavailable", available: "1.0", makecache: "echo \"Error: Failed to synchronize cache for repo 'dead'\"", fails: true},
		{name: "refresh failed", available: "1.0", makecache: "exit 1", fails: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.installed == "" {
				tt.installed = "1.0"
			}
			client := updateAllClient(rpmUpdatesMarker, rpmIgnoredFailureLogPath, "")
			rm := &rpmManager{
				config: &buildkit.Config{Client: client, ImageState: llb.Scratch()}, osType: utils.OSTypeAzureLinux, osVersion: "3.0",
				packageInfo: map[string]string{"zlib": tt.installed},
			}
			_, _, err := rm.unpackAndMergeUpdates(t.Context(), nil, "tool:image", testLinuxPlatform(), false)
			require.NoError(t, err)
			root := t.TempDir()
			output, err := runCommand(t, findCommand(t, solvedCommands(t, client), "tdnf list available"), root, map[string]string{
				"tdnf": "case \"$*\" in\n*clean*) touch $ROOT/cleaned;;\n" +
					"*list*) [ -e $ROOT/cleaned ] && echo 'zlib.x86_64  " + tt.available + "  repo';;\n*makecache*) " + tt.makecache + ";;\nesac",
			})
			assert.Equal(t, tt.fails, err != nil, output)
			_, statErr := os.Stat(filepath.Join(root, rpmUpdatesMarker))
			assert.Equal(t, tt.updates, statErr == nil, output)
		})
	}
}

// Without its epoch, a package can be recorded as its update, which is then not installed.
func TestRPMDistrolessDatabaseKeepsEpochs(t *testing.T) {
	client := updateAllClient(rpmUpdatesMarker, rpmIgnoredFailureLogPath, "")
	rm := &rpmManager{
		config: &buildkit.Config{Client: client, ImageState: llb.Scratch()}, osType: utils.OSTypeAzureLinux, osVersion: "3.0.20240727",
		packageInfo: map[string]string{"ca": "1:3.0-2.azl3", "zlib": "1.3-1.azl3"},
	}
	_, _, err := rm.unpackAndMergeUpdates(t.Context(), nil, "tool:image", testLinuxPlatform(), false)
	require.NoError(t, err)
	root := t.TempDir()
	output, err := runCommand(t, findCommand(t, solvedCommands(t, client), "PACKAGES_PRESENT_ALL"), root, map[string]string{
		"tdnf": `echo "$*" >> $ROOT/tdnf.log; mkdir -p $ROOT/tmp/rootfs/var/lib/rpm`,
	})
	require.NoError(t, err, output)
	calls, err := os.ReadFile(filepath.Join(root, "tdnf.log"))
	require.NoError(t, err)
	assert.Contains(t, string(calls), " ca-1:3.0-2.azl3 zlib-1.3-1.azl3\n")
}
