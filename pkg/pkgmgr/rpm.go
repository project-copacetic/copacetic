package pkgmgr

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/hashicorp/go-multierror"
	rpmVer "github.com/knqyf263/go-rpm-version"
	"github.com/moby/buildkit/client/llb"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
	"k8s.io/apimachinery/pkg/util/sets"
)

const (
	rpmToolsFile    = "rpmTools"
	rpmDBFile       = "rpmDB"
	rpmLibPath      = "/var/lib/rpm"
	rpmSQLLiteDB    = "rpmdb.sqlite"
	rpmNDB          = "Packages.db"
	rpmBDB          = "Packages"
	rpmManifestPath = "/var/lib/rpmmanifest"
	rpmManifest1    = "container-manifest-1"
	rpmManifest2    = "container-manifest-2"
	// Positions in container-manifest-2: name, version-release, install time, build time,
	// vendor, epoch, size, architecture, epoch number, source package. Azure Linux images
	// have "(none)" as the first epoch even of a package with one.
	rpmManifestArchColumn     = 7
	rpmManifestEpochNumColumn = 8
	rpmManifestWildcard       = "container-manifest-*"
	falseConst                = "false"
	trueConst                 = "true"

	resultQueryFormat = "%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"
)

// rpmResultManifestPath is where the tooling container writes the installed
// package versions, outside the image's filesystem.
const rpmResultManifestPath = "/tmp/copa-rpm-manifest"

// rpmIgnoredFailureLogPath is the ignored failure log in the tooling container.
const rpmIgnoredFailureLogPath = "/tmp/" + ignoredFailureLog

type rpmToolPaths map[string]string

type rpmManager struct {
	appliedRecord
	config         *buildkit.Config
	workingFolder  string
	rpmTools       rpmToolPaths
	isDistroless   bool
	isMissingTools bool // image has valid RPM DB but no package manager tools
	packageInfo    map[string]string
	osType         string
	osVersion      string
}

type rpmDBType uint

const (
	RPMDBNone rpmDBType = iota
	RPMDBBerkley
	RPMDBNative
	RPMDBSqlLite
	RPMDBManifests
	RPMDBMixed
	RPMDBInvalid // must be the last in the list

	RPMDBSize = RPMDBInvalid
)

func (st rpmDBType) String() string {
	switch st {
	case RPMDBNone:
		return "RPMDBNone"
	case RPMDBBerkley:
		return "RPMDBBerkley"
	case RPMDBNative:
		return "RPMDBNative"
	case RPMDBSqlLite:
		return "RPMDBSqlLite"
	case RPMDBManifests:
		return "RPMDBManifests"
	case RPMDBMixed:
		return "RPMDBMixed"
	}
	return "Undefined rpmDBType"
}

// Depending on go-rpm-version lib for RPM version comparison rules.
func isValidRPMVersion(v string) bool { // nolint:revive
	err := isValidVersion(v)
	return err == nil
}

func isValidVersion(ver string) error {
	if ver == "" {
		return errors.New("upstream_version is empty")
	}
	if !unicode.IsDigit(rune(ver[0])) {
		return errors.New("upstream_version must start with digit")
	}

	allowedSymbols := ".-+~:^_"
	for _, s := range ver {
		if !unicode.IsDigit(s) && !unicode.IsLetter(s) && !strings.ContainsRune(allowedSymbols, s) {
			return fmt.Errorf("upstream_version %s includes invalid character %q", ver, s)
		}
	}
	return nil
}

func isLessThanRPMVersion(v1, v2 string) bool {
	rpmV1 := rpmVer.NewVersion(v1)
	rpmV2 := rpmVer.NewVersion(v2)
	return rpmV1.LessThan(rpmV2)
}

// Map the target image OSType & OSVersion to an appropriate tooling image.
func getRPMImageName(manifest *unversioned.UpdateManifest, osType string, osVersion string, useCachePrefix bool) string {
	var image, version string
	imagePrefix := "mcr.microsoft.com"

	switch {
	case osType == utils.OSTypeAzureLinux:
		image = "azurelinux/base/core"
		if strings.Contains(osVersion, "3.0") {
			version = "3.0"
		} else {
			version = osVersion
		}
	case utils.IsSUSEImage(osType):
		imagePrefix = "registry.opensuse.org"
		version = osVersion

		switch osType {
		case utils.OSTypeSLES:
			imagePrefix = "registry.suse.com"
			image = "bci/bci-base"
		case utils.OSTypeOpenSUSELeap:
			image = "opensuse/leap"
		case utils.OSTypeOpenSUSETW:
			image = "opensuse/tumbleweed"
		}
	default:
		// Standardize on cbl-mariner as tooling image base as redhat/ubi does not provide static busybox binary
		image = "cbl-mariner/base/core"
		version = "2.0"

		if manifest != nil && manifest.Metadata.OS.Type == utils.OSTypeCBLMariner {
			vers := strings.Split(manifest.Metadata.OS.Version, ".")
			if len(vers) < 2 {
				vers = append(vers, "0")
			}
			version = fmt.Sprintf("%s.%s", vers[0], vers[1])
		}
	}

	log.Debugf("Using %s:%s as basis for tooling image", image, version)

	if useCachePrefix {
		imagePrefix = imageCachePrefix
	}
	return fmt.Sprintf("%s/%s:%s", imagePrefix, image, version)
}

// amazonLinuxMajorVersion returns the major version from an os-release version
// such as "2023" or a scanner's, such as "2023.6.20241010 (Amazon Linux)".
func amazonLinuxMajorVersion(osVersion string) string {
	version, _, _ := strings.Cut(osVersion, " ")
	major, _, _ := strings.Cut(version, ".")
	if major == "2018" {
		// Amazon Linux 1 is versioned by year and month.
		return "1"
	}
	return major
}

// amazonLinuxReleaseVer returns the release that dnf updates Amazon Linux from.
// Amazon Linux 2023 pins its repositories to a dated release, which has no
// updates; "latest" is the only alias its mirrors accept.
func amazonLinuxReleaseVer(osVersion string) string {
	if major := amazonLinuxMajorVersion(osVersion); major == "1" || major == "2" {
		return major
	}
	return "latest"
}

// imageTool returns the shell command that runs one of the image's own dnf
// variants against the release that has its updates. If the image pins the release
// in /etc/dnf/vars, dnf obeys only the flag and older versions of microdnf only the
// environment variable.
func (rm *rpmManager) imageTool(path string) string {
	if rm.osType == utils.OSTypeAmazon {
		if release := amazonLinuxReleaseVer(rm.osVersion); release == "latest" {
			return fmt.Sprintf("DNF_VAR_releasever=%[1]s %[2]s --releasever=%[1]s", release, path)
		}
	}
	return path
}

// getChrootToolImage returns a tooling image suitable for chroot-based patching
// of RPM images that lack their own package management tools. The tooling image
// must contain dnf. We use the target image's own repo configuration via
// --setopt=reposdir. Fedora needs release-matched tooling for its DNF5
// repository layout and RPM database compatibility.
func getChrootToolImage(osType string, osVersion string) string {
	majorVersion := strings.Split(osVersion, ".")[0]

	switch osType {
	case utils.OSTypeFedora:
		return fmt.Sprintf("fedora:%s", osVersion)
	case utils.OSTypeRedHat:
		// AlmaLinux is binary-compatible with RHEL and freely available.
		return fmt.Sprintf("almalinux:%s", majorVersion)
	case utils.OSTypeCentOS:
		return fmt.Sprintf("quay.io/centos/centos:stream%s", majorVersion)
	case utils.OSTypeRocky:
		return fmt.Sprintf("rockylinux:%s", majorVersion)
	case utils.OSTypeAlma, utils.OSTypeAlmaLinux:
		return fmt.Sprintf("almalinux:%s", majorVersion)
	case utils.OSTypeAmazon:
		return fmt.Sprintf("amazonlinux:%s", amazonLinuxMajorVersion(osVersion))
	case utils.OSTypeOracle:
		return fmt.Sprintf("oraclelinux:%s", majorVersion)
	default:
		// For any other RPM distro (e.g. Azure Linux, CBL-Mariner) that
		// somehow ends up on this path, use AlmaLinux 9 as a safe default
		// since the target's own repos will be used.
		return "almalinux:9"
	}
}

func parseRPMTools(b []byte) (rpmToolPaths, error) {
	// rpmTools file is expected contain a string map in the format of:
	// <tool name>:<tool path | `notfound`>
	// ...
	rpmTools := make(rpmToolPaths, bytes.Count(b, []byte("\n"))+1)
	fs := bufio.NewScanner(bytes.NewReader(b))
	for fs.Scan() {
		line := fs.Text()
		key, value, ok := strings.Cut(line, `:`)
		if !ok || strings.Contains(value, `:`) {
			err := fmt.Errorf("unexpected %s file entry: %s", rpmToolsFile, line)
			log.Error(err)
			return nil, err
		}
		if value != "notfound" && value != "" {
			rpmTools[key] = value
		}
	}
	return rpmTools, nil
}

// Check the RPM DB type given image probe results.
func getRPMDBType(b []byte) rpmDBType {
	buf := bytes.NewBuffer(b)
	s := bufio.NewScanner(buf)

	set := sets.New[string]()
	for s.Scan() {
		fullPath := s.Text()
		base := filepath.Base(fullPath)
		set.Insert(base)
	}

	rpmDBs := make([]rpmDBType, 0, RPMDBSize)

	if set.Has(rpmBDB) {
		rpmDBs = append(rpmDBs, RPMDBBerkley)
	}

	if set.Has(rpmNDB) {
		rpmDBs = append(rpmDBs, RPMDBNative)
	}

	if set.Has(rpmSQLLiteDB) {
		rpmDBs = append(rpmDBs, RPMDBSqlLite)
	}

	if set.Has(rpmManifest1) && set.Has(rpmManifest2) {
		rpmDBs = append(rpmDBs, RPMDBManifests)
	}

	switch len(rpmDBs) {
	case 0:
		return RPMDBNone
	case 1:
		return rpmDBs[0]
	default:
		return RPMDBMixed
	}
}

func (rm *rpmManager) InstallUpdates(ctx context.Context, manifest *unversioned.UpdateManifest, ignoreErrors bool) (*llb.State, []string, error) {
	// Resolve set of unique packages to update if UpdateManifest provided, else update all
	var updates unversioned.UpdatePackages
	var rpmComparer VersionComparer
	var rejected []string
	var err error

	if manifest != nil {
		if manifest.Metadata.OS.Type == utils.OSTypeOracle && !ignoreErrors {
			err = errors.New("detected Oracle image passed in\n" +
				"Please read https://project-copacetic.github.io/copacetic/website/troubleshooting before patching your Oracle image")
			return &rm.config.ImageState, nil, err
		}

		rpmComparer = VersionComparer{isValidRPMVersion, isLessThanRPMVersion}
		updates, err = GetUniqueLatestUpdates(manifest.OSUpdates, rpmComparer, ignoreErrors)
		if err != nil {
			return nil, nil, err
		}
		rejected = rejectedUpdateNames(manifest.OSUpdates, rpmComparer)
		if len(updates) == 0 {
			log.Warn("No update packages were specified to apply")
			return suppliedImageState(rm.config), rejected, nil
		}
		log.Debugf("latest unique RPMs: %v", updates)
	}

	imagePlatform, err := rm.config.ImageState.GetPlatform(ctx)
	if err != nil {
		log.Error("unable to get image platform")
		return nil, nil, err
	}

	toolImageName := getRPMImageName(manifest, rm.osType, rm.osVersion, true)
	// check if we can resolve the tool image
	if _, err := tryImage(ctx, toolImageName, rm.config.Client, imagePlatform); err != nil {
		toolImageName = getRPMImageName(manifest, rm.osType, rm.osVersion, false)
	}

	if err := rm.probeRPMStatus(ctx, toolImageName, imagePlatform); err != nil {
		return nil, nil, err
	}

	var updatedImageState *llb.State
	var resultManifestBytes []byte
	switch {
	case rm.isDistroless:
		updatedImageState, resultManifestBytes, err = rm.unpackAndMergeUpdates(ctx, updates, toolImageName, imagePlatform, ignoreErrors)
		if err != nil {
			return nil, nil, err
		}
	case utils.IsSUSEImage(rm.osType):
		updatedImageState, resultManifestBytes, err = rm.zypperChrootInstallUpdates(ctx, updates, toolImageName, imagePlatform, ignoreErrors)
		if err != nil {
			return nil, nil, err
		}
	case rm.isMissingTools:
		chrootToolImage := getChrootToolImage(rm.osType, rm.osVersion)
		log.Infof("Using chroot-based patching with tooling image %s for image missing RPM tools", chrootToolImage)
		updatedImageState, resultManifestBytes, err = rm.dnfChrootInstallUpdates(ctx, updates, chrootToolImage, imagePlatform, ignoreErrors)
		if err != nil {
			return nil, nil, err
		}
	default:
		updatedImageState, resultManifestBytes, err = rm.installUpdates(ctx, updates, ignoreErrors)
		if err != nil {
			return nil, nil, err
		}
	}

	var errPkgs []string
	if manifest != nil {
		// Validate that the deployed packages are of the requested version or better
		errPkgs, err = validateRPMPackageVersions(updates, rpmComparer, resultManifestBytes, ignoreErrors)
		if err != nil {
			return nil, nil, err
		}
	}

	rm.record(updates, errPkgs)
	return updatedImageState, append(errPkgs, rejected...), nil
}

func (rm *rpmManager) probeRPMStatus(ctx context.Context, toolImage string, platform *ocispecs.Platform) error {
	imageStateCurrent := rm.config.ImageState
	if rm.config.PatchedConfigData != nil {
		imageStateCurrent = rm.config.PatchedImageState
	}

	// For SUSE based images we don't need to install all the extra RPM tooling.
	if utils.IsSUSEImage(rm.osType) {
		return nil
	}

	// Spin up a build tooling container to pull and unpack packages to create patch layer.
	toolingBase := llb.Image(toolImage,
		llb.Platform(*platform),
		llb.ResolveModeDefault,
	)

	// List all packages installed in the tooling image
	toolsListed := toolingBase.Run(
		llb.Shlex(`sh -c 'ls /usr/bin > applications.txt'`),
		llb.WithCustomName("Scanning tooling image")).Root()
	installToolsCmd, err := rm.generateToolInstallCmd(ctx, &toolsListed)
	if err != nil {
		return err
	}

	packageManagers := []string{"tdnf", "dnf", "microdnf", "yum", "rpm"}

	toolsInstalled := toolingBase.Run(
		llb.Shlex(installToolsCmd),
		llb.WithProxy(utils.GetProxy()),
		llb.WithCustomName("Installing package management tools"),
	).Root()
	toolsApplied := imageStateCurrent.File(llb.Copy(toolsInstalled, "/usr/sbin/busybox", "/usr/sbin/busybox"))
	mkFolders := toolsApplied.
		File(llb.Mkdir(resultsPath, 0o744, llb.WithParents(true))).
		File(llb.Mkdir(inputPath, 0o744, llb.WithParents(true)))

	rpmDBList := []string{
		filepath.Join(rpmLibPath, rpmBDB),
		filepath.Join(rpmLibPath, rpmNDB),
		filepath.Join(rpmLibPath, rpmSQLLiteDB),
		filepath.Join(rpmManifestPath, rpmManifest1),
		filepath.Join(rpmManifestPath, rpmManifest2),
	}

	toolListPath := filepath.Join(inputPath, "tool_list")
	dbListPath := filepath.Join(inputPath, "rpm_db_list")

	probed := buildkit.WithArrayFile(&mkFolders, toolListPath, packageManagers)
	probed = buildkit.WithArrayFile(&probed, dbListPath, rpmDBList)
	outState := probed.Run(
		llb.AddEnv("TOOL_LIST_PATH", toolListPath),
		llb.AddEnv("DB_LIST_PATH", dbListPath),
		llb.AddEnv("RESULTS_PATH", resultsPath),
		llb.AddEnv("RPM_TOOLS_OUTPUT_FILENAME", rpmToolsFile),
		llb.AddEnv("RPM_DB_LIST_OUTPUT_FILENAME", rpmDBFile),
		llb.AddEnv("BUSYBOX", "/usr/sbin/busybox"),
		llb.Args([]string{
			`/usr/sbin/busybox`, `sh`, `-c`, `
                while IFS= read -r tool; do
                    tool_path="$($BUSYBOX which "$tool")"
                    # Minimal images can link dnf to microdnf, which lacks some commands.
                    case "$tool:$($BUSYBOX readlink -f "$tool_path")" in dnf:*/microdnf|yum:*/microdnf) tool_path="" ;; esac
                    echo "${tool}:${tool_path:-notfound}" >> "${RESULTS_PATH}/${RPM_TOOLS_OUTPUT_FILENAME}"
                done < "$TOOL_LIST_PATH"

                while IFS= read -r db; do
                    echo "$db"
                    if [ -f "$db" ]; then
                        $BUSYBOX cp "$db" "$RESULTS_PATH"
                        echo "$db" >> "${RESULTS_PATH}/${RPM_DB_LIST_OUTPUT_FILENAME}"
                    fi
                done < "$DB_LIST_PATH"
            `,
		})).AddMount(resultsPath, llb.Scratch())

	rpmDBListOutputBytes, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &outState, rpmDBFile)
	if err != nil {
		return err
	}

	// Check type of RPM DB on image to infer Mariner Distroless
	rpmDB := getRPMDBType(rpmDBListOutputBytes)
	log.Debugf("RPM DB Type in image is: %s", rpmDB)
	switch rpmDB {
	case RPMDBManifests:
		rm.isDistroless = true
		rpmManifest2File, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &outState, rpmManifest2)
		if err != nil {
			return err
		}
		// parse container-manifest-2 to get installed package names and versions
		pkgInfo, err := parseManifestFile(string(rpmManifest2File))
		if err != nil {
			return err
		}
		rm.packageInfo = pkgInfo
	case RPMDBNone, RPMDBMixed:
		err := fmt.Errorf("could not find determine RPM DB type of target image: %v", rpmDB)
		log.Error(err)
		return err
	}

	// Parse rpmTools File if not distroless
	if !rm.isDistroless {
		log.Info("Checking for available RPM tools in non-distroless image ...")

		toolsFileBytes, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &outState, rpmToolsFile)
		if err != nil {
			return err
		}

		rpmTools, err := parseRPMTools(toolsFileBytes)
		if err != nil {
			return err
		}

		// If the image has no package managers or no rpm tool, fall back to
		// chroot-based patching via the tooling image instead of failing.
		if rpmTools["tdnf"] == "" && rpmTools["dnf"] == "" && rpmTools["yum"] == "" && rpmTools["microdnf"] == "" {
			log.Warn("image contains no RPM package managers; will use chroot-based patching via tooling image")
			rm.isMissingTools = true
			return nil
		}
		if rpmTools["rpm"] == "" {
			log.Warn("image does not have the rpm tool; will use chroot-based patching via tooling image")
			rm.isMissingTools = true
			return nil
		}

		rm.rpmTools = rpmTools
	}
	return nil
}

func (rm *rpmManager) generateToolInstallCmd(ctx context.Context, toolsListed *llb.State) (string, error) {
	applicationsList, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, toolsListed, "/applications.txt")
	if err != nil {
		return "", err
	}

	// packageManagersInstalled is the package manager(s) available within the tooling image
	// RPM must be excluded from this list as it cannot connect to RPM repos
	var packageManagersInstalled []string
	packageManagerList := []string{"tdnf", "dnf", "microdnf", "yum"}

	for _, packageManager := range packageManagerList {
		if strings.Contains(string(applicationsList), packageManager) {
			packageManagersInstalled = append(packageManagersInstalled, packageManager)
		}
	}

	// missingTools indicates which tools, if any, need to be installed within the tooling image
	var missingTools []string
	requiredToolingList := []string{"busybox", "dnf-utils", "cpio"}

	for _, tool := range requiredToolingList {
		isMissingTool := !strings.Contains(string(applicationsList), tool)
		if isMissingTool {
			missingTools = append(missingTools, tool)
		}

		if tool == "cpio" && !isMissingTool && strings.Contains(string(applicationsList), "rpm2cpio") {
			missingTools = append(missingTools, "cpio")
		}
	}

	// A tooling image could contain multiple package managers
	// Choose the first one detected to use in the installation command
	installCmd := fmt.Sprintf("%s install %s -y", packageManagersInstalled[0], strings.Join(missingTools, " "))

	return installCmd, nil
}

// parseManifestFile returns the version of each package in an rpm manifest. It
// fails if a package is installed for several architectures, because the
// result could only describe one of them.
func parseManifestFile(file string) (map[string]string, error) {
	file = strings.TrimSuffix(file, "\n")
	resultMap := make(map[string]string, strings.Count(file, "\n")+1)
	archs := make(map[string]string, len(resultMap))

	for {
		line, rest, ok := strings.Cut(file, "\n")
		name, version, hasVersion := strings.Cut(line, "\t")
		if !hasVersion {
			return nil, errors.New("unexpected format when parsing rpm manifest file")
		}
		if versionEnd := strings.IndexByte(version, '\t'); versionEnd >= 0 {
			version = version[:versionEnd]
		}
		if columns := strings.Split(line, "\t"); len(columns) > rpmManifestArchColumn {
			arch := columns[rpmManifestArchColumn]
			if other, seen := archs[name]; seen && other != arch {
				return nil, fmt.Errorf("package %s is installed for %s and %s, which is not supported for images without RPM tools", name, other, arch)
			}
			archs[name] = arch
			// Like tdnf, name an epoch only if there is one.
			if len(columns) > rpmManifestEpochNumColumn {
				if epoch, err := strconv.Atoi(columns[rpmManifestEpochNumColumn]); err == nil && epoch > 0 {
					version = fmt.Sprintf("%d:%s", epoch, version)
				}
			}
		}
		resultMap[name] = version
		if !ok {
			break
		}
		file = rest
	}
	return resultMap, nil
}

// Patch a regular RPM-based image with:
//   - sh and an appropriate tool installed on the image (yum, dnf, microdnf)
//   - valid rpm database on the image
func (rm *rpmManager) installUpdates(ctx context.Context, updates unversioned.UpdatePackages, ignoreErrors bool) (*llb.State, []byte, error) {
	if updates != nil {
		if err := ValidateOSPackageNames(updates); err != nil {
			return nil, nil, fmt.Errorf("package name validation failed: %w", err)
		}
	}

	pkgs := ""

	imageStateCurrent := rm.config.ImageState
	if rm.config.PatchedConfigData != nil {
		imageStateCurrent = rm.config.PatchedImageState
	}

	// If specific updates provided, parse into pkg names, else will update all
	if updates != nil {
		// Format the requested updates into a space-separated string
		pkgStrings := []string{}
		for _, u := range updates {
			pkgStrings = append(pkgStrings, u.Name)
		}
		pkgs = strings.Join(pkgStrings, " ")
	}

	// Install patches using available rpm managers in order of preference
	var upgradeCmd, cleanCmd string
	switch {
	case rm.rpmTools["tdnf"] != "" || rm.rpmTools["dnf"] != "":
		dnfTooling := rm.rpmTools["tdnf"]
		if dnfTooling == "" {
			dnfTooling = rm.imageTool(rm.rpmTools["dnf"])
		}
		if updates == nil {
			stateWithCheck, err := rm.checkForUpgrades(ctx, checkUpdatesCmd(dnfTooling, "--refresh -y", rm.rpmTools["tdnf"] != ""))
			if err != nil {
				if !errors.Is(err, types.ErrNoUpdatesFound) {
					return nil, nil, fmt.Errorf("failed while checking for available rpm updates: %w", err)
				}
				return nil, nil, types.ErrNoUpdatesFound
			}
			// Upgrade on top of the check so dnf reuses the metadata cache it built.
			// --refresh then only re-fetches repomd.xml for unchanged repositories.
			imageStateCurrent = stateWithCheck
		}

		upgradeCmd, cleanCmd = fmt.Sprintf("%s upgrade --refresh %s -y", dnfTooling, pkgs), dnfTooling+" clean all"
	case rm.rpmTools["yum"] != "":
		if updates == nil {
			stateWithCheck, err := rm.checkForUpgrades(ctx, checkUpdatesCmd(rm.rpmTools["yum"], "fast", false))
			if err != nil {
				if !errors.Is(err, types.ErrNoUpdatesFound) {
					return nil, nil, fmt.Errorf("failed while checking for available rpm updates: %w", err)
				}
				return nil, nil, types.ErrNoUpdatesFound
			}
			// Upgrade on top of the check so yum reuses the metadata cache it built.
			imageStateCurrent = stateWithCheck
		}

		upgradeCmd, cleanCmd = fmt.Sprintf("%s upgrade %s -y", rm.rpmTools["yum"], pkgs), rm.rpmTools["yum"]+" clean all"
	case rm.rpmTools["microdnf"] != "":
		microdnf := rm.imageTool(rm.rpmTools["microdnf"])
		if updates == nil {
			// microdnf-dnf only links dnf to microdnf, and dnf conflicts with it.
			checkCmd := "if rpm -q microdnf-dnf >/dev/null 2>&1; then rpm -e --nodeps microdnf-dnf; fi\n" +
				microdnf + " install dnf -y || exit 1\n" +
				checkUpdatesCmd(rm.imageTool("dnf"), "--refresh -y", false)
			// The check installs dnf, so the upgrade can't run on top of it without
			// leaving dnf in the patch layer.
			if _, err := rm.checkForUpgrades(ctx, checkCmd); err != nil {
				if !errors.Is(err, types.ErrNoUpdatesFound) {
					return nil, nil, fmt.Errorf("failed while checking for available rpm updates: %w", err)
				}
				return nil, nil, types.ErrNoUpdatesFound
			}
		}

		upgradeCmd, cleanCmd = fmt.Sprintf("%[1]s clean all && %[1]s update %[2]s -y", microdnf, pkgs), microdnf+" clean all"
	default:
		err := errors.New("unexpected: no package manager tools were found for patching")
		return nil, nil, err
	}
	var installed llb.State
	if updates == nil {
		var err error
		// Clean up after a failure as well, since it can be ignored.
		upgradeAllCmd := fmt.Sprintf("if %[1]s; then %[2]s; else %[2]s; false; fi", upgradeCmd, cleanCmd)
		if installed, err = upgradeAll(ctx, rm.config.Client, &imageStateCurrent, upgradeAllCmd, ignoreErrors); err != nil {
			return nil, nil, err
		}
	} else {
		installed = imageStateCurrent.Run(
			buildkit.Sh(upgradeCmd+" && "+cleanCmd),
			llb.WithProxy(utils.GetProxy()),
			llb.WithCustomName(fmt.Sprintf("Installing security updates for %d packages", len(updates))),
		).Root()
	}

	// Write results.manifest to host for post-patch validation
	var resultBytes []byte
	if updates != nil {
		const rpmResultsTemplate = `sh -c 'rpm -qa --queryformat "%s" %s > "%s"'`
		outputResultsCmd := fmt.Sprintf(rpmResultsTemplate, resultQueryFormat, pkgs, resultManifest)
		resultsWritten := installed.Dir(resultsPath).Run(llb.Shlex(outputResultsCmd)).AddMount(resultsPath, llb.Scratch())

		var err error
		resultBytes, err = buildkit.ExtractFileFromState(ctx, rm.config.Client, &resultsWritten, resultManifest)
		if err != nil {
			return nil, nil, err
		}
	}

	// If the image has been patched before, diff the base image and patched image to retain previous patches
	if rm.config.PatchedConfigData != nil {
		// Diff the current image state and new patches. In update-all mode imageStateCurrent is
		// the check step's state, so the check's marker and metadata cache stay out of the patch.
		return repatchMerge(rm.config, &imageStateCurrent, &installed), resultBytes, nil
	}

	// Diff the installed updates and merge that into the target image. In update-all mode
	// imageStateCurrent is the check step's state, so the check's marker and metadata cache
	// stay out of the patch.
	patchDiff := llb.Diff(imageStateCurrent, installed)
	patchMerge := llb.Merge([]llb.State{rm.config.ImageState, patchDiff})

	return &patchMerge, resultBytes, nil
}

const rpmUpdatesMarker = "/updates.txt"

// dnfStrictRepos makes dnf and yum fail when a repository is unavailable, even
// if it is configured to be skipped.
const dnfStrictRepos = `--setopt=skip_if_unavailable=0 --setopt="*.skip_if_unavailable=0"`

// checkUpdatesCmd returns a command that writes rpmUpdatesMarker when tool has
// updates available and fails when it cannot tell. check-update exits with 100
// when there are updates, except in tdnf, which exits with 0 and lists them.
func checkUpdatesCmd(tool, makecacheArgs string, isTDNF bool) string {
	// A tool that skips an unreachable repository still exits with 0.
	checkRepos := fmt.Sprintf(`%s -q %s check-update`, tool, dnfStrictRepos)
	if isTDNF {
		// tdnf ignores skip_if_unavailable=0 and only reports the failure.
		checkRepos = `case "$errors" in *"Failed to synchronize cache"*) false ;; esac`
	}
	// Without fresh metadata, the check would compare against an old state.
	return fmt.Sprintf(`%[1]s clean all && %[1]s makecache %[2]s || { echo "cannot refresh the package repository metadata" >&2; exit 1; }
updates=$(%[1]s -q check-update 2>/updates.err)
status=$?
errors=$(cat /updates.err)
echo "$updates"
echo "$errors" >&2
if [ "$status" -ne 0 ] && [ "$status" -ne 100 ]; then exit "$status"; fi
if [ "$status" -eq 100 ] || [ -n "$updates" ]; then echo > %[3]s; exit 0; fi
%[4]s
case $? in
0) ;;
100) echo > %[3]s ;; # The repository is available again.
*) echo "cannot tell whether updates are available: a package repository is unavailable" >&2; exit 1 ;;
esac`,
		tool, makecacheArgs, rpmUpdatesMarker, checkRepos)
}

// checkForUpgrades runs the check command and returns its state, which still
// holds the repository metadata cache and the updates marker.
func (rm *rpmManager) checkForUpgrades(ctx context.Context, checkCmd string) (llb.State, error) {
	imageStateCurrent := rm.config.ImageState
	if rm.config.PatchedConfigData != nil {
		imageStateCurrent = rm.config.PatchedImageState
	}

	stateWithCheck := imageStateCurrent.Run(
		buildkit.Sh(checkCmd),
		llb.WithProxy(utils.GetProxy()),
		// A cached check would miss updates published since.
		llb.IgnoreCache,
		llb.WithCustomName("Checking for available updates")).Root()

	if err := requireUpdatesMarker(ctx, rm.config.Client, &stateWithCheck, rpmUpdatesMarker); err != nil {
		return llb.State{}, err
	}

	return stateWithCheck, nil
}

func (rm *rpmManager) unpackAndMergeUpdates(ctx context.Context, updates unversioned.UpdatePackages, toolImage string, platform *ocispecs.Platform, ignoreErrors bool) (*llb.State, []byte, error) {
	if updates != nil {
		if err := ValidateOSPackageNames(updates); err != nil {
			return nil, nil, fmt.Errorf("package name validation failed: %w", err)
		}
	}

	// Spin up a build tooling container to fetch and unpack packages to create patch layer.
	// Pull family:version -> need to create version to base image map

	// First try with the specified platform, fallback to host platform if it fails
	toolingBase, err := tryImage(ctx, toolImage, rm.config.Client, platform)
	if err != nil {
		log.Debugf("Failed to resolve tooling image %s with platform %v, falling back to host platform: %v", toolImage, platform, err)
		// Try again without platform specification (uses host platform)
		toolingBase, err = tryImage(ctx, toolImage, rm.config.Client, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to resolve tooling image %s even with host platform fallback: %w", toolImage, err)
		}
		log.Debugf("Successfully resolved tooling image %s using host platform", toolImage)
	}

	// List all packages installed in the tooling image
	toolsListed := toolingBase.Run(llb.Shlex(`sh -c 'ls /usr/bin > applications.txt'`)).Root()
	installToolsCmd, err := rm.generateToolInstallCmd(ctx, &toolsListed)
	if err != nil {
		return nil, nil, err
	}

	// Install busybox. This should reuse the layer cached from probeRPMStatus.
	toolsInstalled := toolingBase.Run(llb.Shlex(installToolsCmd), llb.WithProxy(utils.GetProxy())).Root()
	busyboxCopied := toolsInstalled.Dir(downloadPath).Run(llb.Shlex("cp /usr/sbin/busybox .")).Root()

	// Retrieve all package info from image to be patched.
	jsonPackageData, err := getJSONPackageData(rm.packageInfo)
	if err != nil {
		return nil, nil, err
	}

	// In the case of update all packages, only update packages that are not latest version. Store these packages in packages.txt.
	if updates == nil {
		busyboxCopied = busyboxCopied.Run(
			llb.AddEnv("PACKAGES_PRESENT", string(jsonPackageData)),
			llb.WithProxy(utils.GetProxy()),
			llb.IgnoreCache,
			llb.Args([]string{
				bashName, `-c`, `
                                json_str=$PACKAGES_PRESENT
                                update_packages=""
                                tdnf clean all >/dev/null 2>&1 # The tooling image can contain old metadata.

                                while IFS=':' read -r package version; do
                                    pkg_name=$(echo "$package" | sed 's/^"\(.*\)"$/\1/')

                                    pkg_version=$(echo "$version" | sed 's/^"\(.*\)"$/\1/')
                                    latest_version=$(tdnf list available $pkg_name 2>/dev/null | grep $pkg_name | tail -n 1 | tr -s ' ' | cut -d ' ' -f 2)

                                    # The tdnf of Mariner 2 does not print epochs.
                                    case "$latest_version" in *:*) ;; *) pkg_version=${pkg_version#*:} ;; esac
                                    if [ "$latest_version" != "$pkg_version" ]; then
                                        update_packages="$update_packages $pkg_name"
                                    fi
                                done <<< "$(echo "$json_str" | tr -d '{}\n' | tr ',' '\n')"

                                if [ -n "$update_packages" ]; then
                                    echo "$update_packages" > packages.txt
                                    touch /updates.txt
                                else
                                    # tdnf skips an unreachable repository and only reports the failure.
                                    output=$(tdnf makecache 2>&1) || { echo "$output" >&2; exit 1; }
                                    case "$output" in *"Failed to synchronize cache"*)
                                        echo "$output" >&2
                                        echo "cannot tell whether updates are available: a package repository is unavailable" >&2
                                        exit 1 ;;
                                    esac
                                fi
                        `,
			})).Root()
		if err := requireUpdatesMarker(ctx, rm.config.Client, &busyboxCopied, rpmUpdatesMarker); err != nil {
			if !errors.Is(err, types.ErrNoUpdatesFound) {
				return nil, nil, fmt.Errorf("failed while checking for available rpm updates: %w", err)
			}
			log.Info("No upgradable packages found for this image (RPM distroless path).")
			return nil, nil, err
		}
	}

	// Create a new state for tooling image with all the packages from the image we are trying to patch
	// this will ensure the rpm database is generate for us to use
	rpmdb := busyboxCopied.Run(
		llb.AddEnv("PACKAGES_PRESENT_ALL", string(jsonPackageData)),
		llb.AddEnv("OS_VERSION", rm.osVersion),
		llb.Args([]string{
			bashName, `-xec`, `
								json_str=$PACKAGES_PRESENT_ALL
								packages_formatted=""

								while IFS=':' read -r package version; do
									pkg_name=$(echo "$package" | sed 's/^"\(.*\)"$/\1/')
									pkg_version=$(echo "$version" | sed 's/^"\(.*\)"$/\1/')

									packages_formatted="$packages_formatted $pkg_name-${pkg_version#*:}" # without the epoch

								done <<< "$(echo "$json_str" | tr -d '{}\n' | tr ',' '\n')"

								# Convert OS_VERSION from X.Y.Z to X.Y format
								OS_VERSION_XY=$(echo "$OS_VERSION" | cut -d'.' -f1-2)

								tdnf makecache
								tdnf install -y --releasever=$OS_VERSION_XY --installroot=/tmp/rootfs $packages_formatted

								ls /tmp/rootfs/var/lib/rpm
						`,
		})).AddMount("/tmp/rootfs/var/lib/rpm", llb.Scratch())

	// Download all requested update packages without specifying the version. This works around:
	//  - Reports being slightly out of date, where a newer security revision has displaced the one specified leading to not found errors.
	//  - Reports not specifying version epochs correct (e.g. bsdutils=2.36.1-8+deb11u1 instead of with epoch as 1:2.36.1-8+dev11u1)
	//  - Reports specifying remediation packages for cbl-mariner v1 instead of v2 (e.g. *.cm1.aarch64 instead of *.cm2.aarch64)
	var downloadCmd string

	if updates != nil {
		rpmDownloadTemplate := `
		set -x
		packages="%s"
		echo "$packages"

		mkdir -p /tmp/rootfs/var/lib
		ln -s /tmp/rpmdb /tmp/rootfs/var/lib/rpm

		rpm --dbpath=/tmp/rootfs/var/lib/rpm -qa

		for package in $packages; do
			# Convert OS_VERSION from X.Y.Z to X.Y format
			OS_VERSION_XY=$(echo "$OS_VERSION" | cut -d'.' -f1-2)

			status=0
			output=$(tdnf install -y --releasever=$OS_VERSION_XY --installroot=/tmp/rootfs ${package} 2>&1) || status=$?

			if [ "$IGNORE_ERRORS" = "false" ] && [ "$status" -ne 0 ]; then
				exit "$status"
			fi
		done

		mkdir /tmp/rootfs/var/lib/rpmmanifest

		rpm --dbpath=/tmp/rootfs/var/lib/rpm --erase --allmatches gpg-pubkey-*
		rpm --dbpath=/tmp/rootfs/var/lib/rpm -qa | tee /tmp/rootfs/var/lib/rpmmanifest/container-manifest-1
		rpm --dbpath=/tmp/rootfs/var/lib/rpm -qa --qf "%%{NAME}\t%%{VERSION}-%%{RELEASE}\t%%{INSTALLTIME}\t%%{BUILDTIME}\t%%{VENDOR}\t%%{EPOCH}\t%%{SIZE}\t%%{ARCH}\t%%{EPOCHNUM}\t%%{SOURCERPM}\n" \
		| tee /tmp/rootfs/var/lib/rpmmanifest/container-manifest-2

		rpm --dbpath=/tmp/rootfs/var/lib/rpm -qa
		rm /tmp/rootfs/var/lib/rpm
		rm -rf /tmp/rootfs/var/cache/tdnf

		rpm --dbpath /tmp/rpmdb -qa --qf="%%{NAME}\t%%{EPOCH}:%%{VERSION}-%%{RELEASE}\t%%{ARCH}\n" %s > /tmp/copa-rpm-manifest`

		pkgStrings := []string{}
		for _, u := range updates {
			pkgStrings = append(pkgStrings, u.Name)
		}

		downloadCmd = fmt.Sprintf(rpmDownloadTemplate, strings.Join(pkgStrings, " "), strings.Join(pkgStrings, " "))
	} else {
		// only updated the outdated packages from packages.txt
		downloadCmd = `
		set -x

		packages=$(<packages.txt)
		echo "$packages"
		mkdir -p /tmp/rootfs/var/lib
		ln -s /tmp/rpmdb /tmp/rootfs/var/lib/rpm

		rpm --dbpath=/tmp/rootfs/var/lib/rpm -qa
		for package in $packages; do
			status=0
			output=$(tdnf install -y --releasever=$OS_VERSION --installroot=/tmp/rootfs ${package} 2>&1) || status=$?

			if [ "$status" -ne 0 ]; then
				if [ "$IGNORE_ERRORS" = "false" ]; then exit "$status"; fi
				echo "$output" >> "$IGNORED_FAILURE_LOG"
			fi
		done

		mkdir /tmp/rootfs/var/lib/rpmmanifest

		rpm --dbpath=/tmp/rootfs/var/lib/rpm --erase --allmatches gpg-pubkey-*
		rpm --dbpath=/tmp/rootfs/var/lib/rpm -qa | tee /tmp/rootfs/var/lib/rpmmanifest/container-manifest-1
		rpm --dbpath=/tmp/rootfs/var/lib/rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{INSTALLTIME}\t%{BUILDTIME}\t%{VENDOR}\t%{EPOCH}\t%{SIZE}\t%{ARCH}\t%{EPOCHNUM}\t%{SOURCERPM}\n' \
		| tee /tmp/rootfs/var/lib/rpmmanifest/container-manifest-2


		rpm --dbpath=/tmp/rootfs/var/lib/rpm -qa
		rm /tmp/rootfs/var/lib/rpm
		rm -rf /tmp/rootfs/var/cache/tdnf

		rpm --dbpath /tmp/rpmdb -qa --qf="%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n" > /tmp/copa-rpm-manifest`
	}

	errorValidation := falseConst
	if ignoreErrors {
		errorValidation = trueConst
	}

	run := busyboxCopied.Run(
		llb.AddEnv("OS_VERSION", rm.osVersion),
		llb.AddEnv("IGNORE_ERRORS", errorValidation),
		llb.AddEnv("IGNORED_FAILURE_LOG", rpmIgnoredFailureLogPath),
		buildkit.Sh(downloadCmd),
		llb.WithProxy(utils.GetProxy()),
		llb.AddMount("/tmp/rpmdb", rpmdb),
	)
	downloaded := run.AddMount("/tmp/rootfs", *suppliedImageState(rm.config))

	toolingRoot := run.Root()
	if updates == nil && ignoreErrors {
		if err := warnIgnoredFailure(ctx, rm.config.Client, &toolingRoot, rpmIgnoredFailureLogPath); err != nil {
			return nil, nil, err
		}
	}
	resultBytes, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &toolingRoot, rpmResultManifestPath)
	if err != nil {
		return nil, nil, err
	}

	// If the image has been patched before, the updates were installed into the
	// supplied image, so its earlier updates are kept and are not overwritten by
	// the original's files.
	if rm.config.PatchedConfigData != nil {
		return repatchMerge(rm.config, &rm.config.PatchedImageState, &downloaded), resultBytes, nil
	}

	diffBase := llb.Diff(rm.config.ImageState, downloaded)
	downloaded = llb.Merge([]llb.State{diffBase, downloaded})

	// Diff unpacked packages layers from previous and merge with target
	diff := llb.Diff(rm.config.ImageState, downloaded)
	merged := llb.Merge([]llb.State{llb.Scratch(), rm.config.ImageState, diff})

	return &merged, resultBytes, nil
}

// chrootUpdateResultScript handles the $status and $output of an update in a
// chroot: it stops on a failure unless errors are ignored, and writes the
// updates marker unless there was nothing to do.
const chrootUpdateResultScript = `
                if [ "$status" -ne 0 ]; then
                    if [ "$COPA_IGNORE_ERRORS" != "true" ]; then exit "$status"; fi
                    printf 'exit status %%s\n%%s\n' "$status" "$output" > "${COPA_IGNORED_FAILURE_LOG}"
                fi
                if [ "$status" -ne 0 ] || ! echo "$output" | grep -q "Nothing to do"; then
                    echo "updates_applied" > "${COPA_UPDATES_MARKER}"
                fi`

// runUpdate runs an update on tooling. BuildKit must not reuse an earlier update of
// all packages, which would miss updates published since. An update for a report
// is checked against the versions that the report needs.
func runUpdate(tooling *llb.State, updates unversioned.UpdatePackages, opts ...llb.RunOption) llb.ExecState {
	if updates == nil {
		opts = append(opts, llb.IgnoreCache)
	}
	return tooling.Run(opts...)
}

func (rm *rpmManager) zypperChrootInstallUpdates(ctx context.Context, updates unversioned.UpdatePackages, toolImage string, platform *ocispecs.Platform, ignoreErrors bool) (*llb.State, []byte, error) { //nolint:lll
	if updates != nil {
		if err := ValidateOSPackageNames(updates); err != nil {
			return nil, nil, fmt.Errorf("package name validation failed: %w", err)
		}
	}

	pkgs := ""

	// Use the patched image state if available (for re-patching scenarios)
	imageStateCurrent := rm.config.ImageState
	if rm.config.PatchedConfigData != nil {
		imageStateCurrent = rm.config.PatchedImageState
	}

	// Spin up a build tooling container to fetch and install packages
	// inside a chroot directory to create the patch layer.

	// First try with the specified platform, fallback to host platform if it fails
	toolingBase, err := tryImage(ctx, toolImage, rm.config.Client, platform)
	if err != nil {
		log.Debugf("Failed to resolve tooling image %s with platform %v, falling back to host platform: %v", toolImage, platform, err)
		// Try again without platform specification (uses host platform)
		toolingBase, err = tryImage(ctx, toolImage, rm.config.Client, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to resolve tooling image %s even with host platform fallback: %w", toolImage, err)
		}
		log.Debugf("Successfully resolved tooling image %s using host platform", toolImage)
	}

	chrootDir := "/tmp/rootfs"

	// If specific updates provided, parse into pkg names, else will update all
	if updates != nil {
		// Format the requested updates into a space-separated string
		pkgStrings := []string{}
		for _, u := range updates {
			pkgStrings = append(pkgStrings, u.Name)
		}
		pkgs = strings.Join(pkgStrings, " ")
	}

	// We capture zypper's output to detect if any packages were actually updated
	// Zypper outputs "Nothing to do." when no updates are available. It does so
	// too when it skipped an unavailable repository, but then exits with 106.
	updatesMarkerFile := "/tmp/updates_applied.txt"
	zypperCmd := `
                if ! { [[ -e "${COPA_RPM_DB_DIR}/Packages.db" ]] || [[ -e "${COPA_RPM_DB_DIR}/rpmdb.sqlite" ]] || [[ -e "${COPA_RPM_DB_DIR}/Packages" ]]; }; then echo "RPM DB not found"; exit 1; fi
                zypper --non-interactive refresh
                output=$(zypper --non-interactive --installroot "${COPA_CHROOT_DIR}" up --no-recommends %s 2>&1)
                status=$?
                echo "$output"
` + chrootUpdateResultScript + `
                zypper --installroot "${COPA_CHROOT_DIR}" clean --all
                rm -rf "${COPA_CHROOT_DIR}"/var/cache/zypp/* "${COPA_CHROOT_DIR}"/var/log/zypp/*
                rm -rf "${COPA_CHROOT_DIR}"/var/tmp/* "${COPA_CHROOT_DIR}"/usr/share/doc/packages/*
                rpm --dbpath "${COPA_CHROOT_DIR}"/var/lib/rpm -qa --qf="%%{NAME}\t%%{EPOCH}:%%{VERSION}-%%{RELEASE}\t%%{ARCH}\n" %s > "${COPA_MANIFEST_FILE}"
	`
	zypperCmd = fmt.Sprintf(zypperCmd, pkgs, pkgs)

	run := runUpdate(&toolingBase, updates,
		llb.AddEnv("COPA_CHROOT_DIR", chrootDir),
		llb.AddEnv("COPA_RPM_DB_DIR", chrootDir+rpmLibPath),
		llb.AddEnv("COPA_MANIFEST_FILE", rpmResultManifestPath),
		llb.AddEnv("COPA_UPDATES_MARKER", updatesMarkerFile),
		llb.AddEnv("COPA_IGNORE_ERRORS", strconv.FormatBool(ignoreErrors)),
		llb.AddEnv("COPA_IGNORED_FAILURE_LOG", rpmIgnoredFailureLogPath),
		buildkit.Sh(zypperCmd),
		llb.WithProxy(utils.GetProxy()),
	)

	downloaded := run.AddMount(chrootDir, imageStateCurrent)
	toolingRoot := run.Root()

	// For no-report mode, check if any updates were actually applied
	if updates == nil {
		if err := requireUpdatesMarker(ctx, rm.config.Client, &toolingRoot, updatesMarkerFile); err != nil {
			if !errors.Is(err, types.ErrNoUpdatesFound) {
				return nil, nil, fmt.Errorf("failed to update packages (zypper path): %w", err)
			}
			log.Info("No upgradable packages found for this image (zypper path).")
			return nil, nil, err
		}
		if ignoreErrors {
			if err := warnIgnoredFailure(ctx, rm.config.Client, &toolingRoot, rpmIgnoredFailureLogPath); err != nil {
				return nil, nil, err
			}
		}
	}

	resultBytes, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &toolingRoot, rpmResultManifestPath)
	if err != nil {
		return nil, nil, err
	}

	if rm.config.PatchedConfigData != nil {
		// The updates were installed into the supplied image, which already
		// holds the previous patch. Reapplying a diff from the original on top
		// of that patch would restore files the new update removed; the caller
		// squashes the re-patch into one layer.
		return &downloaded, resultBytes, nil
	}

	// Diff the installed updates and merge that into the target image
	patchDiff := llb.Diff(rm.config.ImageState, downloaded)
	patchMerge := llb.Merge([]llb.State{rm.config.ImageState, patchDiff})

	return &patchMerge, resultBytes, nil
}

// dnfChrootInstallUpdates patches an RPM-based image that has a valid RPM
// database but lacks package management tools (dnf, yum, rpm, etc.) by using a
// tooling image with dnf and mounting the target image as a chroot directory.
// The target image's own repo configuration is used via --setopt=reposdir.
func (rm *rpmManager) dnfChrootInstallUpdates(ctx context.Context, updates unversioned.UpdatePackages, toolImage string, platform *ocispecs.Platform, ignoreErrors bool) (*llb.State, []byte, error) {
	pkgs := ""

	// Use the patched image state if available (for re-patching scenarios)
	imageStateCurrent := rm.config.ImageState
	if rm.config.PatchedConfigData != nil {
		imageStateCurrent = rm.config.PatchedImageState
	}

	// Validate package names before interpolating them into shell commands.
	if updates != nil {
		if err := ValidateOSPackageNames(updates); err != nil {
			return nil, nil, err
		}
	}

	// First try with the specified platform, fallback to host platform if it fails
	toolingBase, err := tryImage(ctx, toolImage, rm.config.Client, platform)
	if err != nil {
		log.Debugf("Failed to resolve tooling image %s with platform %v, falling back to host platform: %v", toolImage, platform, err)
		toolingBase, err = tryImage(ctx, toolImage, rm.config.Client, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to resolve tooling image %s even with host platform fallback: %w", toolImage, err)
		}
		log.Debugf("Successfully resolved tooling image %s using host platform", toolImage)
	}

	chrootDir := "/tmp/rootfs"
	reposDir := chrootDir + "/etc/yum.repos.d"
	if rm.osType == utils.OSTypeFedora {
		// Fedora 45 moved vendor repository definitions out of /etc.
		reposDir += "," + chrootDir + "/usr/share/dnf5/repos.d"
	}

	// If specific updates provided, parse into pkg names, else will update all
	if updates != nil {
		pkgStrings := []string{}
		for _, u := range updates {
			pkgStrings = append(pkgStrings, u.Name)
		}
		pkgs = strings.Join(pkgStrings, " ")
	}

	// We use the target image's own repo configuration through --setopt=reposdir
	// so the tooling image only needs to provide the dnf binary.
	// --nogpgcheck is required for this chroot flow because dnf executes from the
	// tooling image while using repo files mounted from the target rootfs.
	// In minimal/toolless images, repo GPG key references (often file:// paths
	// under /etc/pki in the target) may not resolve correctly in this execution
	// context, causing signature checks to fail even when repos are valid.
	updatesMarkerFile := "/tmp/updates_applied.txt"
	checkRepos := ""
	if updates == nil {
		// dnf also has nothing to do when it skipped an unavailable repository.
		// check-update exits with 100 if there are updates that upgrade left out.
		checkRepos = `
                if [ "$status" -eq 0 ] && echo "$output" | grep -q "Nothing to do"; then
                    check_output=$(target_dnf -q ` + dnfStrictRepos + ` check-update 2>&1)
                    check_status=$?
                    if [ "$check_status" -ne 0 ]; then
                        if [ "$check_status" -eq 100 ]; then echo "These updates are available but cannot be installed:"; fi
                        echo "$check_output"
                        output=$check_output
                        status=$check_status
                    fi
                fi`
	}
	dnfCmd := `
                if ! [[ -d "${COPA_CHROOT_DIR}/var/lib/rpm" ]]; then echo "RPM DB not found"; exit 1; fi
                target_dnf() {
                    dnf --installroot="${COPA_CHROOT_DIR}" \
                        --setopt=reposdir="${COPA_REPOS_DIR}" \
                        --releasever="${COPA_RELEASE_VER}" \
                        --nogpgcheck \
                        --refresh \
                        "$@"
                }
                output=$(target_dnf upgrade -y %s 2>&1)
                status=$?
                echo "$output"` + checkRepos + chrootUpdateResultScript + `
                dnf --installroot="${COPA_CHROOT_DIR}" \
                    --setopt=reposdir="${COPA_REPOS_DIR}" \
                    clean all 2>/dev/null || true
                rm -rf "${COPA_CHROOT_DIR}"/var/cache/dnf/* "${COPA_CHROOT_DIR}"/var/log/dnf.*
                rpm --dbpath "${COPA_CHROOT_DIR}"/var/lib/rpm -qa --qf="%%{NAME}\t%%{EPOCH}:%%{VERSION}-%%{RELEASE}\t%%{ARCH}\n" %s > "${COPA_MANIFEST_FILE}"
	`
	dnfCmd = fmt.Sprintf(dnfCmd, pkgs, pkgs)

	// Derive the release version (major.minor) for dnf --releasever
	releaseVer := rm.osVersion
	parts := strings.Split(rm.osVersion, ".")
	if len(parts) >= 2 {
		releaseVer = parts[0] + "." + parts[1]
	}
	if rm.osType == utils.OSTypeAmazon {
		releaseVer = amazonLinuxReleaseVer(rm.osVersion)
	}

	run := runUpdate(&toolingBase, updates,
		llb.AddEnv("COPA_CHROOT_DIR", chrootDir),
		llb.AddEnv("COPA_REPOS_DIR", reposDir),
		llb.AddEnv("COPA_RELEASE_VER", releaseVer),
		llb.AddEnv("COPA_MANIFEST_FILE", rpmResultManifestPath),
		llb.AddEnv("COPA_UPDATES_MARKER", updatesMarkerFile),
		llb.AddEnv("COPA_IGNORE_ERRORS", strconv.FormatBool(ignoreErrors)),
		llb.AddEnv("COPA_IGNORED_FAILURE_LOG", rpmIgnoredFailureLogPath),
		buildkit.Sh(dnfCmd),
		llb.WithProxy(utils.GetProxy()),
	)

	downloaded := run.AddMount(chrootDir, imageStateCurrent)
	toolingRoot := run.Root()

	// For no-report mode, check if any updates were actually applied
	if updates == nil {
		if err := requireUpdatesMarker(ctx, rm.config.Client, &toolingRoot, updatesMarkerFile); err != nil {
			if !errors.Is(err, types.ErrNoUpdatesFound) {
				return nil, nil, fmt.Errorf("failed to update packages (dnf chroot path): %w", err)
			}
			log.Info("No upgradable packages found for this image (dnf chroot path).")
			return nil, nil, err
		}
		if ignoreErrors {
			if err := warnIgnoredFailure(ctx, rm.config.Client, &toolingRoot, rpmIgnoredFailureLogPath); err != nil {
				return nil, nil, err
			}
		}
	}

	resultBytes, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &toolingRoot, rpmResultManifestPath)
	if err != nil {
		return nil, nil, err
	}

	if rm.config.PatchedConfigData != nil {
		// The updates were installed into the supplied image, which already
		// holds the previous patch. Reapplying a diff from the original on top
		// of that patch would restore files the new update removed; the caller
		// squashes the re-patch into one layer.
		return &downloaded, resultBytes, nil
	}

	// Diff the installed updates and merge that into the target image
	patchDiff := llb.Diff(rm.config.ImageState, downloaded)
	patchMerge := llb.Merge([]llb.State{rm.config.ImageState, patchDiff})

	return &patchMerge, resultBytes, nil
}

func (rm *rpmManager) GetPackageType() string {
	return "rpm"
}

func rpmReadResultsManifest(b []byte) ([]string, error) {
	if b == nil {
		return nil, fmt.Errorf("nil result manifest buffer")
	}
	return splitManifestLines(b), nil
}

func getJSONPackageData(packageInfo map[string]string) ([]byte, error) {
	data, err := json.Marshal(packageInfo)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal rm.packageInfo %w", err)
	}

	return data, nil
}

func validateRPMPackageVersions(updates unversioned.UpdatePackages, cmp VersionComparer, resultsBytes []byte, ignoreErrors bool) ([]string, error) {
	lines, err := rpmReadResultsManifest(resultsBytes)
	if err != nil {
		return nil, err
	}

	// Not strictly necessary, but sort the two lists to not take a dependency on the
	// ordering behavior of rpm -qa output
	sort.Slice(updates, func(i, j int) bool {
		return updates[i].Name < updates[j].Name
	})
	log.Debugf("Required updates: %s", updates)

	sort.Strings(lines)
	log.Debugf("Resulting updates: %s", lines)

	// results.manifest file is expected to the `rpm -qa <packages ...>`
	// using the resultQueryFormat with tab delimiters. A package can be
	// installed more than once, such as for several architectures.
	installed := make(map[string][]string, len(lines))
	for _, line := range lines {
		name, _, _ := strings.Cut(line, "\t")
		installed[name] = append(installed[name], line)
	}

	// Assert rpm info list doesn't contain more packages than expected
	if len(installed) > len(updates) {
		err = fmt.Errorf("expected %d updates, installed %d", len(updates), len(installed))
		log.Error(err)
		return nil, err
	}

	var allErrors *multierror.Error
	var errorPkgs []string
	for _, update := range updates {
		instances := installed[update.Name]
		if len(instances) == 0 {
			if withhold, err := absentPackage(update.Name, update.InstalledVersion, update.FixedVersion, cmp); withhold {
				errorPkgs = append(errorPkgs, update.Name)
				if err != nil {
					allErrors = multierror.Append(allErrors, err)
				}
			}
			continue
		}

		// Every installed instance has to be fixed.
		fixed := true
		for _, line := range instances {
			if err := validateRPMInstance(line, &update, cmp); err != nil {
				log.Error(err)
				allErrors = multierror.Append(allErrors, err)
				fixed = false
			}
		}
		if !fixed {
			errorPkgs = append(errorPkgs, update.Name)
		}
	}

	if ignoreErrors {
		return errorPkgs, nil
	}

	return errorPkgs, allErrors.ErrorOrNil()
}

// validateRPMInstance checks that a results manifest line for update's package
// is at the fixed version or later.
func validateRPMInstance(line string, update *unversioned.UpdatePackage, cmp VersionComparer) error {
	fields := strings.Split(line, "\t")
	if len(fields) != 3 {
		return fmt.Errorf("unexpected result manifest entry %q for package %s: missing architecture", line, update.Name)
	}
	// rpm prints "(none)" for a package without an epoch, which compares
	// as epoch 0.
	version, arch := strings.TrimPrefix(fields[1], "(none):"), fields[2]

	if !cmp.IsValid(version) {
		return fmt.Errorf("invalid version %s found for package %s", version, update.Name)
	}
	// Both versions carry their epochs, which outrank the version: a fix
	// that raises the epoch is not met by a higher version at a lower one.
	if cmp.LessThan(version, update.FixedVersion) {
		return fmt.Errorf("downloaded package %s version %s lower than required %s for update", update.Name, version, update.FixedVersion)
	}
	log.Infof("Validated package %s (%s) version %s meets requested version %s", update.Name, arch, version, update.FixedVersion)
	return nil
}
