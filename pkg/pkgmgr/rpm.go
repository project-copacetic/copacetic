package pkgmgr

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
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
	rpmTool             = "rpm"
	rpmToolsFile        = "rpmTools"
	rpmDBFile           = "rpmDB"
	rpmLibPath          = "/var/lib/rpm"
	rpmSQLLiteDB        = "rpmdb.sqlite"
	rpmNDB              = "Packages.db"
	rpmBDB              = "Packages"
	rpmManifestPath     = "/var/lib/rpmmanifest"
	rpmManifest1        = "container-manifest-1"
	rpmManifest2        = "container-manifest-2"
	rpmManifestWildcard = "container-manifest-*"
	falseConst          = "false"
	trueConst           = "true"

	resultQueryFormat = "%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"
)

const (
	// Keep the manifest and marker in tooling, outside the target mount.
	rpmResultManifestPath = "/tmp/copa-rpm-manifest"
	rpmChrootDir          = "/tmp/rootfs"
	rpmUpdatesMarker      = "/tmp/updates_applied.txt"
)

type rpmToolPaths map[string]string

type rpmManager struct {
	mirrors        repoMirrors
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
		return fmt.Sprintf("amazonlinux:%s", osVersion)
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

	return updatedImageState, append(errPkgs, rejected...), nil
}

func (rm *rpmManager) probeRPMStatus(ctx context.Context, toolImage string, platform *ocispecs.Platform) error {
	// For SUSE based images we don't need to install all the extra RPM tooling.
	if utils.IsSUSEImage(rm.osType) {
		return nil
	}

	// Spin up a build tooling container to pull and unpack packages to create patch layer.
	toolingBase := llb.Image(toolImage,
		llb.Platform(*platform),
		llb.ResolveModeDefault,
	)

	packageManagers := []string{"tdnf", "dnf", "microdnf", "yum", rpmTool}
	toolsApplied := suppliedImageState(rm.config).File(llb.Copy(rm.prepareRPMTools(&toolingBase), "/usr/sbin/busybox", "/usr/sbin/busybox"))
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
		if rpmTools[rpmTool] == "" {
			log.Warn("image does not have the rpm tool; will use chroot-based patching via tooling image")
			rm.isMissingTools = true
			return nil
		}

		rm.rpmTools = rpmTools
	}
	return nil
}

// Probe and distroless downloads share one cached exec. Discover executables
// on the worker instead of solving and downloading a directory listing first.
func (rm *rpmManager) prepareRPMTools(base *llb.State) llb.State {
	const install = `set -eu
set --
for tool in /usr/sbin/busybox /usr/bin/dnf-utils /usr/bin/cpio; do
    [ -x "$tool" ] || set -- "$@" "${tool##*/}"
done
[ "$#" -gt 0 ] || exit 0
for manager in tdnf dnf microdnf yum; do
    if command -v "$manager" >/dev/null; then exec "$manager" install "$@" -y; fi
done
echo "no package manager found in RPM tooling image" >&2
exit 1`
	return base.Run(
		rm.mirrors.command("/", shellPath, "-c", install),
		llb.WithProxy(utils.GetProxy()),
		llb.WithCustomName("Installing package management tools"),
	).Root()
}

func parseManifestFile(file string) (map[string]string, error) {
	file = strings.TrimSuffix(file, "\n")
	resultMap := make(map[string]string, strings.Count(file, "\n")+1)

	for {
		line, rest, ok := strings.Cut(file, "\n")
		name, version, hasVersion := strings.Cut(line, "\t")
		if !hasVersion {
			return nil, errors.New("unexpected format when parsing rpm manifest file")
		}
		if versionEnd := strings.IndexByte(version, '\t'); versionEnd >= 0 {
			version = version[:versionEnd]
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
	if err := ValidateOSPackageNames(updates); err != nil {
		return nil, nil, fmt.Errorf("package name validation failed: %w", err)
	}

	tool := cmp.Or(rm.rpmTools["tdnf"], rm.rpmTools["dnf"])
	var check, upgrade string
	reuseCheck := true
	switch {
	case tool != "":
		check = `%[1]s clean all && %[1]s makecache --refresh -y; if [ "$(%[1]s -q check-update | wc -l)" -ne 0 ]; then echo >> /updates.txt; fi`
		upgrade = "upgrade --refresh"
	case rm.rpmTools["yum"] != "":
		tool = rm.rpmTools["yum"]
		check = `%[1]s clean all && %[1]s makecache fast; if [ "$(%[1]s -q check-update | wc -l)" -ne 0 ]; then echo >> /updates.txt; fi`
		upgrade = "upgrade"
	case rm.rpmTools["microdnf"] != "":
		tool = rm.rpmTools["microdnf"]
		check = `%[1]s install dnf -y; dnf clean all && dnf makecache --refresh -y; dnf check-update -y; if [ $? -ne 0 ]; then echo >> /updates.txt; fi;`
		upgrade = "update"
		reuseCheck = false // The check installs dnf, which must not enter the patch.
	default:
		return nil, nil, errors.New("unexpected: no package manager tools were found for patching")
	}

	// Refresh and rewrite together when the check can serve as the lower side
	// of the patch diff. Otherwise prepare the repositories before the install.
	imageStateCurrent := *suppliedImageState(rm.config)
	mirrors := rm.mirrors
	if mirrors.rules != "" && (updates != nil || !reuseCheck) {
		imageStateCurrent = imageStateCurrent.Run(mirrors.command("/"), llb.WithCustomName("Configuring temporary RPM repositories")).Root()
		mirrors = repoMirrors{}
	}
	customName := "Installing security updates"
	var names []string
	if updates == nil {
		checked := imageStateCurrent.Run(
			mirrors.command("/", "sh", "-c", fmt.Sprintf(check, tool)),
			llb.WithCustomName("Checking for available updates")).Root()
		const marker = "/updates.txt"
		if _, err := buildkit.TryExtractFileFromState(ctx, rm.config.Client, &checked, marker); err != nil {
			if isMarkerMissingErr(err, marker) || errors.Is(err, types.ErrNoUpdatesFound) {
				return nil, nil, types.ErrNoUpdatesFound
			}
			return nil, nil, fmt.Errorf("failed while checking for available rpm updates: %w", err)
		}
		if reuseCheck {
			imageStateCurrent = checked
		}
	} else {
		for _, u := range updates {
			names = append(names, u.Name)
		}
		customName = fmt.Sprintf("Installing security updates for %d packages", len(updates))
	}
	pkgs := strings.Join(names, " ")
	installCmd := fmt.Sprintf(`sh -c '%[1]s %[2]s %[3]s -y && %[1]s clean all'`, tool, upgrade, pkgs)
	installed := imageStateCurrent.Run(
		llb.Shlex(installCmd),
		llb.WithProxy(utils.GetProxy()),
		llb.WithCustomName(customName),
	).Root()

	// Validate no errors were encountered if updating all
	if updates == nil && !ignoreErrors {
		installed = installed.Run(
			buildkit.Sh("if [ -s error_log.txt ]; then cat error_log.txt; exit 1; fi"),
			llb.WithCustomName("Validating package updates")).Root()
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

	return mergePackageUpdates(rm.config, &imageStateCurrent, &installed), resultBytes, nil
}

// resolveTooling retains the host-platform fallback shared by the external RPM paths.
func (rm *rpmManager) resolveTooling(ctx context.Context, image string, platform *ocispecs.Platform) (llb.State, error) {
	base, err := tryImage(ctx, image, rm.config.Client, platform)
	if err == nil {
		return base, nil
	}
	log.Debugf("Failed to resolve tooling image %s with platform %v, falling back to host platform: %v", image, platform, err)
	base, err = tryImage(ctx, image, rm.config.Client, nil)
	if err != nil {
		return llb.State{}, fmt.Errorf("failed to resolve tooling image %s even with host platform fallback: %w", image, err)
	}
	log.Debugf("Successfully resolved tooling image %s using host platform", image)
	return base, nil
}

func (rm *rpmManager) unpackAndMergeUpdates(ctx context.Context, updates unversioned.UpdatePackages, toolImage string, platform *ocispecs.Platform, ignoreErrors bool) (*llb.State, []byte, error) {
	if updates != nil {
		if err := ValidateOSPackageNames(updates); err != nil {
			return nil, nil, fmt.Errorf("package name validation failed: %w", err)
		}
	}

	toolingBase, err := rm.resolveTooling(ctx, toolImage, platform)
	if err != nil {
		return nil, nil, err
	}
	busyboxCopied := rm.prepareRPMTools(&toolingBase).Dir(downloadPath).Run(llb.Shlex("cp /usr/sbin/busybox .")).Root()

	// Retrieve all package info from image to be patched.
	jsonPackageData, err := getJSONPackageData(rm.packageInfo)
	if err != nil {
		return nil, nil, err
	}

	// In the case of update all packages, only update packages that are not latest version. Store these packages in packages.txt.
	if updates == nil {
		busyboxCopied = busyboxCopied.Run(
			llb.AddEnv("PACKAGES_PRESENT", string(jsonPackageData)),
			llb.Args([]string{
				bashName, `-c`, `
                                json_str=$PACKAGES_PRESENT
                                update_packages=""

                                while IFS=':' read -r package version; do
                                    pkg_name=$(echo "$package" | sed 's/^"\(.*\)"$/\1/')

                                    pkg_version=$(echo "$version" | sed 's/^"\(.*\)"$/\1/')
                                    latest_version=$(yum list available $pkg_name 2>/dev/null | grep $pkg_name | tail -n 1 | tr -s ' ' | cut -d ' ' -f 2)

                                    if [ "$latest_version" != "$pkg_version" ]; then
                                        update_packages="$update_packages $pkg_name"
                                    fi
                                done <<< "$(echo "$json_str" | tr -d '{}\n' | tr ',' '\n')"

                                if [ -n "$update_packages" ]; then
                                    echo "$update_packages" > packages.txt
                                    touch /updates.txt
                                fi
                        `,
			})).Root()
		if _, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &busyboxCopied, "/updates.txt"); err != nil {
			log.Info("No upgradable packages found for this image (RPM distroless path).")
			return nil, nil, types.ErrNoUpdatesFound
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

									packages_formatted="$packages_formatted $pkg_name-$pkg_version"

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
			package="${package%%.*}" # trim anything after the first "."
			# Convert OS_VERSION from X.Y.Z to X.Y format
			OS_VERSION_XY=$(echo "$OS_VERSION" | cut -d'.' -f1-2)

			output=$(tdnf install -y --releasever=$OS_VERSION_XY --installroot=/tmp/rootfs ${package} 2>&1)

			if [ "$IGNORE_ERRORS" = "false" ] && [ $? -ne 0 ]; then
				exit $?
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
			package="${package%%.*}" # trim anything after the first "."
			output=$(tdnf install -y --releasever=$OS_VERSION --installroot=/tmp/rootfs ${package} 2>&1)

			if [ "$IGNORE_ERRORS" = "false" ] && [ $? -ne 0 ]; then
				exit $?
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
		buildkit.Sh(downloadCmd),
		llb.WithProxy(utils.GetProxy()),
		llb.AddMount("/tmp/rpmdb", rpmdb),
	)
	downloaded := run.AddMount("/tmp/rootfs", *suppliedImageState(rm.config))

	toolingRoot := run.Root()
	resultBytes, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &toolingRoot, rpmResultManifestPath)
	if err != nil {
		return nil, nil, err
	}

	// If the image has been patched before, the updates were installed into the
	// supplied image, so its earlier updates are kept and are not overwritten by
	// the original's files.
	if rm.config.PatchedConfigData != nil {
		return mergePackageUpdates(rm.config, &rm.config.PatchedImageState, &downloaded), resultBytes, nil
	}

	diffBase := llb.Diff(rm.config.ImageState, downloaded)
	downloaded = llb.Merge([]llb.State{diffBase, downloaded})

	// Diff unpacked packages layers from previous and merge with target
	diff := llb.Diff(rm.config.ImageState, downloaded)
	merged := llb.Merge([]llb.State{llb.Scratch(), rm.config.ImageState, diff})

	return &merged, resultBytes, nil
}

func (rm *rpmManager) zypperChrootInstallUpdates(ctx context.Context, updates unversioned.UpdatePackages, toolImage string, platform *ocispecs.Platform, ignoreErrors bool) (*llb.State, []byte, error) { //nolint:lll
	if updates != nil {
		if err := ValidateOSPackageNames(updates); err != nil {
			return nil, nil, fmt.Errorf("package name validation failed: %w", err)
		}
	}

	pkgs := ""

	toolingBase, err := rm.resolveTooling(ctx, toolImage, platform)
	if err != nil {
		return nil, nil, err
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

	// Build the zypper command with error handling based on ignoreErrors
	// We capture zypper's output to detect if any packages were actually updated
	// Zypper outputs "Nothing to do." when no updates are available
	var zypperCmd string
	if ignoreErrors {
		zypperCmd = `
                if ! { [[ -e "${COPA_RPM_DB_DIR}/Packages.db" ]] || [[ -e "${COPA_RPM_DB_DIR}/rpmdb.sqlite" ]] || [[ -e "${COPA_RPM_DB_DIR}/Packages" ]]; }; then echo "RPM DB not found"; exit 1; fi
                zypper --non-interactive refresh
                output=$(zypper --non-interactive --installroot "${COPA_CHROOT_DIR}" up --no-recommends %s 2>&1) || true
                echo "$output"
                if ! echo "$output" | grep -q "Nothing to do."; then
                    echo "updates_applied" > "${COPA_UPDATES_MARKER}"
                fi
                zypper --installroot "${COPA_CHROOT_DIR}" clean --all
                rm -rf "${COPA_CHROOT_DIR}"/var/cache/zypp/* "${COPA_CHROOT_DIR}"/var/log/zypp/*
                rm -rf "${COPA_CHROOT_DIR}"/var/tmp/* "${COPA_CHROOT_DIR}"/usr/share/doc/packages/*
                rpm --dbpath "${COPA_CHROOT_DIR}"/var/lib/rpm -qa --qf="%%{NAME}\t%%{EPOCH}:%%{VERSION}-%%{RELEASE}\t%%{ARCH}\n" %s > "${COPA_MANIFEST_FILE}"
	`
	} else {
		zypperCmd = `
                if ! { [[ -e "${COPA_RPM_DB_DIR}/Packages.db" ]] || [[ -e "${COPA_RPM_DB_DIR}/rpmdb.sqlite" ]] || [[ -e "${COPA_RPM_DB_DIR}/Packages" ]]; }; then echo "RPM DB not found"; exit 1; fi
                zypper --non-interactive refresh
                output=$(zypper --non-interactive --installroot "${COPA_CHROOT_DIR}" up --no-recommends %s 2>&1)
                zypper_exit=$?
                echo "$output"
                if [ $zypper_exit -ne 0 ]; then exit $zypper_exit; fi
                if ! echo "$output" | grep -q "Nothing to do."; then
                    echo "updates_applied" > "${COPA_UPDATES_MARKER}"
                fi
                zypper --installroot "${COPA_CHROOT_DIR}" clean --all
                rm -rf "${COPA_CHROOT_DIR}"/var/cache/zypp/* "${COPA_CHROOT_DIR}"/var/log/zypp/*
                rm -rf "${COPA_CHROOT_DIR}"/var/tmp/* "${COPA_CHROOT_DIR}"/usr/share/doc/packages/*
                rpm --dbpath "${COPA_CHROOT_DIR}"/var/lib/rpm -qa --qf="%%{NAME}\t%%{EPOCH}:%%{VERSION}-%%{RELEASE}\t%%{ARCH}\n" %s > "${COPA_MANIFEST_FILE}"
	`
	}
	zypperCmd = fmt.Sprintf(zypperCmd, pkgs, pkgs)

	run := toolingBase.Run(
		llb.AddEnv("COPA_CHROOT_DIR", rpmChrootDir),
		llb.AddEnv("COPA_RPM_DB_DIR", rpmChrootDir+rpmLibPath),
		llb.AddEnv("COPA_MANIFEST_FILE", rpmResultManifestPath),
		llb.AddEnv("COPA_UPDATES_MARKER", rpmUpdatesMarker),
		rm.mirrors.command("/", shellPath, "-c", zypperCmd),
		llb.WithProxy(utils.GetProxy()),
	)

	return rm.chrootResult(ctx, &run, updates == nil, "zypper")
}

// dnfChrootInstallUpdates patches an RPM-based image that has a valid RPM
// database but lacks package management tools (dnf, yum, rpm, etc.) by using a
// tooling image with dnf and mounting the target image as a chroot directory.
// The target image's own repo configuration is used via --setopt=reposdir.
func (rm *rpmManager) dnfChrootInstallUpdates(ctx context.Context, updates unversioned.UpdatePackages, toolImage string, platform *ocispecs.Platform, ignoreErrors bool) (*llb.State, []byte, error) {
	pkgs := ""

	// Validate package names before interpolating them into shell commands.
	if updates != nil {
		if err := ValidateOSPackageNames(updates); err != nil {
			return nil, nil, err
		}
	}

	toolingBase, err := rm.resolveTooling(ctx, toolImage, platform)
	if err != nil {
		return nil, nil, err
	}

	repoDirs := []string{"/etc/yum.repos.d"}
	if rm.osType == utils.OSTypeFedora {
		// Fedora 45 moved vendor repository definitions out of /etc.
		repoDirs = append(repoDirs, "/usr/share/dnf5/repos.d")
	}
	reposRoot := rpmChrootDir
	if rm.mirrors.rules != "" {
		// Follow each .repo link in the target root, not in the tooling image.
		// Wildcards need an existing parent even when empty matches are allowed.
		reposRoot = "/copa-repos"
		for _, dir := range repoDirs {
			source := suppliedImageState(rm.config).File(llb.Mkdir(dir, 0o755, llb.WithParents(true)))
			toolingBase = toolingBase.File(llb.Mkdir(reposRoot+dir, 0o755, llb.WithParents(true)).
				Copy(source, dir+"/*.repo", reposRoot+dir+"/", &llb.CopyInfo{
					AllowWildcard: true, AllowEmptyWildcard: true, FollowSymlinks: true,
				}))
		}
		toolingBase = toolingBase.Run(rm.mirrors.command(reposRoot), llb.WithCustomName("Configuring temporary DNF repositories")).Root()
	}
	for i, dir := range repoDirs {
		repoDirs[i] = reposRoot + dir
	}

	// If specific updates provided, parse into pkg names, else will update all
	if updates != nil {
		pkgStrings := []string{}
		for _, u := range updates {
			pkgStrings = append(pkgStrings, u.Name)
		}
		pkgs = strings.Join(pkgStrings, " ")
	}

	// Build the dnf command with error handling based on ignoreErrors.
	// We use the target image's own repo configuration through --setopt=reposdir
	// so the tooling image only needs to provide the dnf binary.
	// --nogpgcheck is required for this chroot flow because dnf executes from the
	// tooling image while using repo files mounted from the target rootfs.
	// In minimal/toolless images, repo GPG key references (often file:// paths
	// under /etc/pki in the target) may not resolve correctly in this execution
	// context, causing signature checks to fail even when repos are valid.
	var dnfCmd string
	if ignoreErrors {
		dnfCmd = `
                if ! [[ -d "${COPA_CHROOT_DIR}/var/lib/rpm" ]]; then echo "RPM DB not found"; exit 1; fi
                output=$(dnf --installroot="${COPA_CHROOT_DIR}" \
                    --setopt=reposdir="${COPA_REPOS_DIR}" \
                    --releasever="${COPA_RELEASE_VER}" \
                    --nogpgcheck \
                    upgrade -y %s 2>&1) || true
                echo "$output"
                if ! echo "$output" | grep -q "Nothing to do"; then
                    echo "updates_applied" > "${COPA_UPDATES_MARKER}"
                fi
                dnf --installroot="${COPA_CHROOT_DIR}" \
                    --setopt=reposdir="${COPA_REPOS_DIR}" \
                    clean all 2>/dev/null || true
                rm -rf "${COPA_CHROOT_DIR}"/var/cache/dnf/* "${COPA_CHROOT_DIR}"/var/log/dnf.*
                rpm --dbpath "${COPA_CHROOT_DIR}"/var/lib/rpm -qa --qf="%%{NAME}\t%%{EPOCH}:%%{VERSION}-%%{RELEASE}\t%%{ARCH}\n" %s > "${COPA_MANIFEST_FILE}"
	`
	} else {
		dnfCmd = `
                if ! [[ -d "${COPA_CHROOT_DIR}/var/lib/rpm" ]]; then echo "RPM DB not found"; exit 1; fi
                output=$(dnf --installroot="${COPA_CHROOT_DIR}" \
                    --setopt=reposdir="${COPA_REPOS_DIR}" \
                    --releasever="${COPA_RELEASE_VER}" \
                    --nogpgcheck \
                    upgrade -y %s 2>&1)
                dnf_exit=$?
                echo "$output"
                if [ $dnf_exit -ne 0 ]; then exit $dnf_exit; fi
                if ! echo "$output" | grep -q "Nothing to do"; then
                    echo "updates_applied" > "${COPA_UPDATES_MARKER}"
                fi
                dnf --installroot="${COPA_CHROOT_DIR}" \
                    --setopt=reposdir="${COPA_REPOS_DIR}" \
                    clean all 2>/dev/null || true
                rm -rf "${COPA_CHROOT_DIR}"/var/cache/dnf/* "${COPA_CHROOT_DIR}"/var/log/dnf.*
                rpm --dbpath "${COPA_CHROOT_DIR}"/var/lib/rpm -qa --qf="%%{NAME}\t%%{EPOCH}:%%{VERSION}-%%{RELEASE}\t%%{ARCH}\n" %s > "${COPA_MANIFEST_FILE}"
	`
	}
	dnfCmd = fmt.Sprintf(dnfCmd, pkgs, pkgs)

	// Derive the release version (major.minor) for dnf --releasever
	releaseVer := rm.osVersion
	parts := strings.Split(rm.osVersion, ".")
	if len(parts) >= 2 {
		releaseVer = parts[0] + "." + parts[1]
	}

	run := toolingBase.Run(
		llb.AddEnv("COPA_CHROOT_DIR", rpmChrootDir),
		llb.AddEnv("COPA_REPOS_DIR", strings.Join(repoDirs, ",")),
		llb.AddEnv("COPA_RELEASE_VER", releaseVer),
		llb.AddEnv("COPA_MANIFEST_FILE", rpmResultManifestPath),
		llb.AddEnv("COPA_UPDATES_MARKER", rpmUpdatesMarker),
		buildkit.Sh(dnfCmd),
		llb.WithProxy(utils.GetProxy()),
	)

	return rm.chrootResult(ctx, &run, updates == nil, "dnf chroot")
}

// Export only the updated target mount. The tooling root (including any
// mirrored repo files) is used for the marker and results manifest only.
func (rm *rpmManager) chrootResult(ctx context.Context, run *llb.ExecState, updateAll bool, name string) (*llb.State, []byte, error) {
	downloaded := run.AddMount(rpmChrootDir, *suppliedImageState(rm.config))
	toolingRoot := run.Root()
	if updateAll {
		if _, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &toolingRoot, rpmUpdatesMarker); err != nil {
			log.Infof("No upgradable packages found for this image (%s path).", name)
			return nil, nil, types.ErrNoUpdatesFound
		}
	}
	resultBytes, err := buildkit.ExtractFileFromState(ctx, rm.config.Client, &toolingRoot, rpmResultManifestPath)
	if err != nil {
		return nil, nil, err
	}
	if rm.config.PatchedConfigData != nil {
		// The installroot already includes earlier patches and their deletions.
		return &downloaded, resultBytes, nil
	}
	return mergePackageUpdates(rm.config, &rm.config.ImageState, &downloaded), resultBytes, nil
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

	// Assert rpm info list doesn't contain more entries than expected
	if len(lines) > len(updates) {
		err = fmt.Errorf("expected %d updates, installed %d", len(updates), len(lines))
		log.Error(err)
		return nil, err
	}

	// Walk files and check update name is prefix for file name
	// results.manifest file is expected to the `rpm -qa <packages ...>`
	// using the resultQueryFormat with tab delimiters.
	var allErrors *multierror.Error
	var errorPkgs []string
	lineIndex := 0
	for _, update := range updates {
		// An update is absent when no result line is left or the next one is
		// another package's.
		var line string
		if lineIndex < len(lines) {
			line = lines[lineIndex]
		}
		nameLen := len(update.Name)
		if len(line) <= nameLen || line[:nameLen] != update.Name || line[nameLen] != '\t' {
			if withhold, err := absentPackage(update.Name, update.InstalledVersion, update.FixedVersion, cmp); withhold {
				errorPkgs = append(errorPkgs, update.Name)
				if err != nil {
					allErrors = multierror.Append(allErrors, err)
				}
			}
			continue
		}

		// Found a match, trim prefix and drop the arch suffix to get version string
		archIndex := strings.LastIndexByte(line, '\t')
		lineIndex++
		if archIndex <= nameLen {
			err := fmt.Errorf("unexpected result manifest entry %q for package %s: missing architecture", line, update.Name)
			log.Error(err)
			errorPkgs = append(errorPkgs, update.Name)
			allErrors = multierror.Append(allErrors, err)
			continue
		}
		// rpm prints "(none)" for a package without an epoch, which compares
		// as epoch 0.
		version := strings.TrimPrefix(line[nameLen+1:archIndex], "(none):")

		if !cmp.IsValid(version) {
			err := fmt.Errorf("invalid version %s found for package %s", version, update.Name)
			log.Error(err)
			errorPkgs = append(errorPkgs, update.Name)
			allErrors = multierror.Append(allErrors, err)
			continue
		}
		// Both versions carry their epochs, which outrank the version: a fix
		// that raises the epoch is not met by a higher version at a lower one.
		if cmp.LessThan(version, update.FixedVersion) {
			err = fmt.Errorf("downloaded package %s version %s lower than required %s for update", update.Name, version, update.FixedVersion)
			log.Error(err)
			errorPkgs = append(errorPkgs, update.Name)
			allErrors = multierror.Append(allErrors, err)
			continue
		}
		log.Infof("Validated package %s version %s meets requested version %s", update.Name, version, update.FixedVersion)
	}

	if ignoreErrors {
		return errorPkgs, nil
	}

	return errorPkgs, allErrors.ErrorOrNil()
}
