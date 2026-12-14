package frontend

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	container_types "github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"
	"github.com/stretchr/testify/require"
)

const (
	// defaultBridgeGateway is the default Docker bridge gateway IP.
	defaultBridgeGateway    = "172.17.0.1"
	frontendNginxBaseImage  = "docker.io/library/nginx:1.27.0-bookworm@sha256:98f8ec75657d21b924fe4f69b6b9bff2f6550ea48838af479d8894a852000e40"
	frontendPythonBaseImage = "docker.io/library/python:3.11.9-slim-bookworm@sha256:8fb099199b9f2d70342674bd9dbccd3ed03a258f26bbd1d556822c6dfc60c317"
	buildCommand            = "build"
	buildctlOptionFlag      = "--opt"
	outputFlag              = "--output"
)

// ensureBuildxBuilder creates a BuildKit builder with insecure registry support for testing.
func ensureBuildxBuilder(t *testing.T) string {
	builderName := "copa-frontend-test-builder"

	// Remove existing builder if it exists
	_ = exec.Command("docker", "buildx", "rm", builderName).Run()

	// Create buildkitd.toml config for insecure registries
	configContent := `[registry."localhost:5000"]
  http = true
  insecure = true

[registry."172.17.0.1:5000"] 
  http = true
  insecure = true`

	configFile := "/tmp/buildkitd-frontend-test.toml"
	err := os.WriteFile(configFile, []byte(configContent), 0o600)
	if err != nil {
		t.Fatalf("Failed to create buildkitd config: %v", err)
	}

	// Create new builder with insecure registry config
	cmd := exec.Command("docker", "buildx", "create", "--name", builderName,
		"--driver", "docker-container",
		"--driver-opt", "network=host",
		"--config", configFile,
		"--buildkitd-flags", "--allow-insecure-entitlement=network.host --allow-insecure-entitlement=security.insecure")

	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Failed to create buildx builder: %v\nOutput: %s", err, output)
	}

	// Bootstrap the builder
	cmd = exec.Command("docker", "buildx", "inspect", "--bootstrap", builderName)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Failed to bootstrap buildx builder: %v\nOutput: %s", err, output)
	}

	return fmt.Sprintf("docker-container://buildx_buildkit_%s0", builderName)
}

func TestFrontendPatch(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping test in short mode")
	}

	// Check if buildctl is available
	if _, err := exec.LookPath("buildctl"); err != nil {
		t.Skip("skipping frontend tests; buildctl binary not found in path")
	}

	// Check if trivy is available
	if _, err := exec.LookPath("trivy"); err != nil {
		t.Skip("skipping frontend tests; trivy binary not found in path")
	}

	// Setup local registry for testing
	ctx := context.Background()
	setupLocalRegistry(ctx, t)
	defer stopLocalRegistry(t)

	// Build the frontend image
	buildFrontendImage(t)

	// Test cases - now using actual Trivy scans
	testCases := []struct {
		name       string
		baseImage  string
		localImage string
		extraOpts  map[string]string // Extra build options for pkg-types, library-patch-level, etc.
		skipTest   string            // Skip reason if test should be skipped
	}{
		{
			name:       "nginx-debian",
			baseImage:  frontendNginxBaseImage,
			localImage: "localhost:5000/nginx:1.27.0-bookworm",
		},
		{
			name:       "alpine",
			baseImage:  "docker.io/library/alpine:3.18",
			localImage: "localhost:5000/alpine:3.18",
		},
		{
			name:       "ubuntu",
			baseImage:  "docker.io/library/ubuntu:20.04",
			localImage: "localhost:5000/ubuntu:20.04",
		},
		{
			name:       "python-app-library-only",
			baseImage:  frontendPythonBaseImage,
			localImage: "localhost:5000/python:3.11.9-slim-bookworm",
			extraOpts: map[string]string{
				"pkg-types": "library",
				// The fixture's library fixes are all minor or major bumps.
				"library-patch-level": "major",
			},
		},
		{
			name:       "python-app-library-and-os",
			baseImage:  frontendPythonBaseImage,
			localImage: "localhost:5000/python:3.11.9-slim-bookworm",
			extraOpts: map[string]string{
				"pkg-types": "os,library",
				// The fixture has no eligible minor fixes under the 0.x policy.
				"library-patch-level": "major",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipTest != "" {
				t.Skip(tc.skipTest)
			}
			runFrontendTest(t, tc.baseImage, tc.localImage, tc.extraOpts)
		})
	}

	// Test native Chisel comprehensive updates through the frontend.
	t.Run("native-chisel-named-release", func(t *testing.T) {
		runFrontendNamedChiselTest(t)
	})
	t.Run("native-chisel-local-release-context", func(t *testing.T) {
		runFrontendLocalChiselReleaseTest(t)
	})

	// Test multiplatform with directory-based reports
	t.Run("multiplatform-directory", func(t *testing.T) {
		runFrontendMultiplatformTest(t)
	})

	// Test SBOM and provenance attestation generation
	t.Run("sbom-provenance-attestations", func(t *testing.T) {
		runFrontendAttestationTest(t)
	})
}

func runFrontendTest(t *testing.T, baseImage, localImage string, extraOpts map[string]string) {
	// Copy image to local registry
	t.Logf("Copying %s to %s", baseImage, localImage)
	copyCmd := exec.Command("oras", "cp", baseImage, localImage)
	output, err := copyCmd.CombinedOutput()
	require.NoErrorf(t, err, "oras cp failed:\n%s", string(output))
	defer removeLocalImage(t, localImage)

	// Create temp directory and output file
	tempDir, err := os.MkdirTemp("", "copa-frontend-test-*")
	require.NoError(t, err, "failed to create temp directory")
	defer os.RemoveAll(tempDir)

	// Run Trivy scan to generate actual vulnerability report
	reportFile := filepath.Join(tempDir, "report.json")
	t.Logf("Scanning %s with Trivy to generate report", localImage)

	// Determine pkg-types for Trivy scan
	pkgTypes := "os" // default
	if extraOpts != nil && extraOpts["pkg-types"] != "" {
		pkgTypes = extraOpts["pkg-types"]
		// For library scanning, we need to scan both os and library
		if strings.Contains(pkgTypes, "library") {
			pkgTypes = "os,library"
		}
	}

	trivyArgs := []string{
		"image",
		"--format", "json",
		outputFlag, reportFile,
		"--quiet",
		"--no-progress",
		"--pkg-types", pkgTypes,
		"--insecure", // Allow scanning images from insecure registries
		localImage,
	}

	t.Logf("Running Trivy with pkg-types=%s", pkgTypes)
	trivyCmd := exec.Command("trivy", trivyArgs...)

	trivyOutput, err := trivyCmd.CombinedOutput()
	if err != nil {
		t.Logf("Trivy scan output: %s", string(trivyOutput))
		require.NoError(t, err, "failed to run trivy scan")
	}

	// Verify the report file was created
	if _, err := os.Stat(reportFile); err != nil {
		t.Fatalf("Trivy report file was not created: %v", err)
	}

	t.Logf("Trivy report generated at: %s", reportFile)

	// Create a reports directory for the --local context
	reportsDir := filepath.Join(tempDir, "reports")
	err = os.MkdirAll(reportsDir, 0o755)
	require.NoError(t, err, "failed to create reports directory")

	// Copy report file to the reports directory
	reportBaseName := filepath.Base(reportFile)
	contextReportPath := filepath.Join(reportsDir, reportBaseName)
	reportData, err := os.ReadFile(reportFile)
	require.NoError(t, err, "failed to read report file")
	err = os.WriteFile(contextReportPath, reportData, 0o600)
	require.NoError(t, err, "failed to copy report to reports context")

	outputTar := filepath.Join(tempDir, "patched.tar")

	// Build the buildctl command for frontend patching with the new --local approach
	// Get bridge gateway IP from environment or use default
	bridgeGateway := os.Getenv("DOCKER_BRIDGE_GATEWAY")
	if bridgeGateway == "" {
		bridgeGateway = defaultBridgeGateway
	}
	frontendImageRef := strings.Replace(frontendImage, "localhost:5000", fmt.Sprintf("%s:5000", bridgeGateway), 1)
	localImageRef := strings.Replace(localImage, "localhost:5000", fmt.Sprintf("%s:5000", bridgeGateway), 1)

	args := []string{
		buildCommand,
		"--frontend=gateway.v0",
		buildctlOptionFlag, fmt.Sprintf("source=%s", frontendImageRef),
		buildctlOptionFlag, fmt.Sprintf("image=%s", localImageRef),
		buildctlOptionFlag, fmt.Sprintf("report=%s", reportBaseName), // Report file name within the context
		buildctlOptionFlag, "scanner=trivy",
		"--local", fmt.Sprintf("report=%s", reportsDir), // Pass reports directory as local context
		buildctlOptionFlag, "context:report=local:report", // Map the context
		outputFlag, "type=oci,dest=" + outputTar,
		buildctlOptionFlag, "platform=linux/amd64",
	}

	// Add extra options from test case (pkg-types, library-patch-level, etc.)
	for key, value := range extraOpts {
		args = append(args, buildctlOptionFlag, fmt.Sprintf("%s=%s", key, value))
		t.Logf("Adding extra option: %s=%s", key, value)
	}

	// Handle buildx:// address - this buildctl version doesn't support buildx://
	actualAddr := buildkitAddr
	if buildkitAddr == "buildx://" {
		// This buildctl version doesn't support buildx://, so we create our own builder
		actualAddr = ensureBuildxBuilder(t)
		t.Logf("buildx:// not supported by this buildctl version, using %s", actualAddr)
	}

	args = append([]string{"--addr", actualAddr}, args...)

	// Allow insecure registry access
	args = append(args, "--allow", "security.insecure")

	t.Logf("Running buildctl with frontend using report file: %s", reportBaseName)
	t.Logf("BuildKit command: %v", args)
	cmd := exec.Command("buildctl", args...)
	output, err = cmd.CombinedOutput()
	require.NoError(t, err, fmt.Sprintf("buildctl failed: %s", string(output)))

	// Verify the output tar was created
	if _, err := os.Stat(outputTar); err != nil {
		t.Fatalf("Output tar was not created: %v", err)
	}

	// A library run must upgrade library packages, not only build an image (#1789).
	if strings.Contains(pkgTypes, "library") {
		requireFewerLibraryVulns(t, reportFile, outputTar, tempDir)
	}

	// Load the patched image
	t.Logf("Loading patched image from %s", outputTar)
	loadCmd := exec.Command("docker", "load", "-i", outputTar)
	loadOutput, err := loadCmd.CombinedOutput()
	require.NoError(t, err, fmt.Sprintf("failed to load patched image: %s", string(loadOutput)))

	// Extract image name from docker load output
	loadOutputStr := string(loadOutput)
	t.Logf("Docker load output: %s", loadOutputStr)

	// The load output typically contains "Loaded image: <image-name>" or "Loaded image ID: <id>"
	// We'll accept success if the load command succeeded
	if strings.Contains(loadOutputStr, "Loaded image") {
		t.Logf("Successfully loaded patched image")
	} else {
		t.Logf("Image loaded but couldn't parse image name from output")
	}
}

// requireFewerLibraryVulns rescans the patched OCI tar and requires fewer library vulnerabilities than
// the original report.
func requireFewerLibraryVulns(t *testing.T, reportFile, patchedTar, dir string) {
	t.Helper()
	// Trivy reads an OCI layout directory, not an OCI tar.
	layoutDir := filepath.Join(dir, "patched-oci")
	require.NoError(t, os.MkdirAll(layoutDir, 0o755))
	out, err := exec.Command("tar", "-xf", patchedTar, "-C", layoutDir).CombinedOutput()
	require.NoErrorf(t, err, "failed to unpack the patched image:\n%s", out)

	patchedReport := filepath.Join(dir, "patched-report.json")
	out, err = exec.Command("trivy", "image",
		"--input", layoutDir,
		"--format", "json",
		outputFlag, patchedReport,
		"--quiet",
		"--pkg-types", "library",
		// pip 26.2+ ships an SBOM of the packages it bundles, which Copa can't patch (see test/e2e/python).
		"--skip-files", "**/pip/_vendor/bom.cdx.json",
	).CombinedOutput()
	require.NoErrorf(t, err, "trivy scan of the patched image failed:\n%s", out)

	before, after := countLibraryVulns(t, reportFile), countLibraryVulns(t, patchedReport)
	t.Logf("Library vulnerabilities: %d before patching, %d after", before, after)
	require.Less(t, after, before, "library packages were not patched")
}

func countLibraryVulns(t *testing.T, reportFile string) int {
	t.Helper()
	data, err := os.ReadFile(reportFile)
	require.NoError(t, err)
	var report struct {
		Results []struct {
			Class           string
			Vulnerabilities []json.RawMessage
		}
	}
	require.NoError(t, json.Unmarshal(data, &report))
	count := 0
	for _, result := range report.Results {
		if result.Class == "lang-pkgs" {
			count += len(result.Vulnerabilities)
		}
	}
	return count
}

func setupLocalRegistry(ctx context.Context, t *testing.T) {
	// Check if registry is already running and clean it up
	dockerCli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	require.NoError(t, err, "failed to create docker client")

	containers, err := dockerCli.ContainerList(ctx, container_types.ListOptions{All: true})
	require.NoError(t, err, "failed to list containers")

	for i := range containers {
		container := &containers[i]
		if slices.Contains(container.Names, "/registry-frontend-test") {
			// Remove existing registry
			err := dockerCli.ContainerRemove(ctx, container.ID, container_types.RemoveOptions{Force: true})
			require.NoError(t, err, "failed to remove existing registry container")
			break
		}
	}

	// Start registry container
	t.Log("Starting local Docker registry for frontend tests...")
	cmd := exec.Command("docker", "run", "-d", "-p", "5000:5000", "--name", "registry-frontend-test", "registry:2")
	err = cmd.Run()
	require.NoError(t, err, "failed to start registry container")

	// Wait for registry to be ready
	time.Sleep(3 * time.Second)
	t.Log("Local registry is ready at localhost:5000")
}

func stopLocalRegistry(t *testing.T) {
	t.Log("Stopping local Docker registry...")
	cmd := exec.Command("docker", "rm", "-f", "registry-frontend-test")
	_ = cmd.Run() // ignore errors during cleanup
}

func buildFrontendImage(t *testing.T) {
	t.Logf("Building Copa frontend image: %s", frontendImage)

	// Set working directory to project root (3 levels up from test/e2e/frontend)
	wd, _ := os.Getwd()
	projectRoot := filepath.Join(wd, "..", "..", "..")

	// Build the actual published frontend.Dockerfile so the e2e test
	// exercises the same rootfs (distroless, no shell) that ships to users.
	// Previously this test wrapped the binary in an alpine image, which
	// masked regressions like #1597 (missing /tmp on the scratch rootfs).
	dockerfilePath := filepath.Join(projectRoot, "frontend.Dockerfile")
	if _, err := os.Stat(dockerfilePath); err != nil {
		t.Fatalf("frontend.Dockerfile not found at %s: %v", dockerfilePath, err)
	}

	// Build the Docker image - use buildx with --load if available
	var cmd *exec.Cmd
	if _, err := exec.LookPath("docker"); err == nil {
		// Check if buildx is available
		if checkCmd := exec.Command("docker", "buildx", "version"); checkCmd.Run() == nil {
			cmd = exec.Command("docker", "buildx", buildCommand, "--load", "-f", "frontend.Dockerfile", "-t", frontendImage, ".")
		} else {
			cmd = exec.Command("docker", buildCommand, "-f", "frontend.Dockerfile", "-t", frontendImage, ".")
		}
	}
	cmd.Dir = projectRoot
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	require.NoError(t, err, "failed to build frontend image from frontend.Dockerfile")
	t.Logf("Frontend image built successfully: %s", frontendImage)

	// Push the frontend image to the local registry so BuildKit can access it
	// Use localhost for pushing (from host) but bridge gateway for BuildKit access
	localPushImage := "localhost:5000/copa-frontend:test"

	// Allow Docker bridge gateway to be configurable via environment variable
	bridgeGateway := os.Getenv("DOCKER_BRIDGE_GATEWAY")
	if bridgeGateway == "" {
		bridgeGateway = defaultBridgeGateway
	}
	buildkitAccessImage := fmt.Sprintf("%s:5000/copa-frontend:test", bridgeGateway)

	tagCmd := exec.Command("docker", "tag", frontendImage, localPushImage)
	err = tagCmd.Run()
	require.NoError(t, err, "failed to tag frontend image")

	pushCmd := exec.Command("docker", "push", localPushImage)
	pushOutput, err := pushCmd.CombinedOutput()
	require.NoError(t, err, fmt.Sprintf("failed to push frontend image: %v\nOutput: %s", err, string(pushOutput)))

	// Update the frontendImage variable to use the bridge gateway IP for BuildKit access
	frontendImage = buildkitAccessImage
	t.Logf("Frontend image pushed to local registry and accessible via: %s", frontendImage)
}

func runFrontendMultiplatformTest(t *testing.T) {
	// Use nginx as a multiarch image
	baseImage := frontendNginxBaseImage
	localImage := "localhost:5000/nginx-multiarch:1.27.0-bookworm"

	// Copy image to local registry
	t.Logf("Copying %s to %s", baseImage, localImage)
	copyCmd := exec.Command("oras", "cp", baseImage, localImage)
	output, err := copyCmd.CombinedOutput()
	require.NoErrorf(t, err, "oras cp failed:\n%s", string(output))
	defer removeLocalImage(t, localImage)

	// Create temp directory and platform reports
	tempDir, err := os.MkdirTemp("", "copa-frontend-multiarch-*")
	require.NoError(t, err, "failed to create temp directory")
	defer os.RemoveAll(tempDir)

	// Create reports directory for multiplatform reports
	reportsDir := filepath.Join(tempDir, "reports")
	err = os.MkdirAll(reportsDir, 0o755)
	require.NoError(t, err, "failed to create reports directory")

	// Generate reports for different platforms
	platforms := []struct {
		name     string
		platform string
		filename string
	}{
		{"amd64", "linux/amd64", "linux-amd64.json"},
		{"arm64", "linux/arm64", "linux-arm64.json"},
	}

	reportsGenerated := 0
	for _, p := range platforms {
		reportFile := filepath.Join(reportsDir, p.filename)
		t.Logf("Generating %s report for platform %s", p.name, p.platform)

		trivyCmd := exec.Command("trivy", "image",
			"--format", "json",
			outputFlag, reportFile,
			"--platform", p.platform,
			"--quiet",
			"--no-progress",
			"--insecure",
			localImage)

		trivyOutput, err := trivyCmd.CombinedOutput()
		if err != nil {
			t.Logf("Trivy scan output for %s: %s", p.name, string(trivyOutput))
			// Skip this platform if scan fails rather than failing the whole test
			t.Logf("Skipping platform %s due to scan failure", p.name)
			continue
		}

		// Verify the report file was created
		if _, err := os.Stat(reportFile); err != nil {
			t.Logf("Report file was not created for platform %s: %v", p.name, err)
			continue
		}

		t.Logf("Report generated for %s at: %s", p.name, reportFile)
		reportsGenerated++
	}

	if reportsGenerated == 0 {
		t.Fatal("no vulnerability reports could be generated for any platform; " +
			"this indicates a real failure in scanner/buildkit/network setup, not a flake — " +
			"investigate the per-platform t.Logf output above")
	}

	outputTar := filepath.Join(tempDir, "multiarch-patched.tar")

	// Build the buildctl command for multiplatform frontend patching
	// Get bridge gateway IP from environment or use default
	bridgeGateway := os.Getenv("DOCKER_BRIDGE_GATEWAY")
	if bridgeGateway == "" {
		bridgeGateway = defaultBridgeGateway
	}
	frontendImageRef := strings.Replace(frontendImage, "localhost:5000", fmt.Sprintf("%s:5000", bridgeGateway), 1)
	localImageRef := strings.Replace(localImage, "localhost:5000", fmt.Sprintf("%s:5000", bridgeGateway), 1)

	args := []string{
		buildCommand,
		"--frontend=gateway.v0",
		buildctlOptionFlag, fmt.Sprintf("source=%s", frontendImageRef),
		buildctlOptionFlag, fmt.Sprintf("image=%s", localImageRef),
		buildctlOptionFlag, "report=.", // Point to reports directory root
		buildctlOptionFlag, "scanner=trivy",
		"--local", fmt.Sprintf("report=%s", reportsDir), // Pass reports directory as local context
		buildctlOptionFlag, "context:report=local:report", // Map the context
		outputFlag, "type=oci,dest=" + outputTar,
		buildctlOptionFlag, "platform=linux/amd64,linux/arm64", // Multiplatform build
	}

	// Handle buildx:// address
	actualAddr := buildkitAddr
	if buildkitAddr == "buildx://" {
		actualAddr = ensureBuildxBuilder(t)
		t.Logf("buildx:// not supported by this buildctl version, using %s", actualAddr)
	}

	args = append([]string{"--addr", actualAddr}, args...)
	args = append(args, "--allow", "security.insecure")

	t.Logf("Running buildctl with multiplatform frontend")
	t.Logf("BuildKit command: %v", args)
	cmd := exec.Command("buildctl", args...)
	output, err = cmd.CombinedOutput()
	require.NoError(t, err, fmt.Sprintf("buildctl multiplatform failed: %s", string(output)))

	// Verify the output tar was created
	if _, err := os.Stat(outputTar); err != nil {
		t.Fatalf("Output tar was not created: %v", err)
	}

	t.Logf("Successfully built multiplatform patched image")
}

func removeLocalImage(_ *testing.T, image string) {
	cmd := exec.Command("docker", "rmi", "-f", image)
	_ = cmd.Run() // ignore errors during cleanup
}

// runFrontendAttestationTest tests that SBOM and provenance attestations can be generated
// when using the Copa BuildKit frontend with docker buildx build.
func runFrontendAttestationTest(t *testing.T) {
	// This test uses docker buildx build instead of buildctl because
	// the --sbom and --provenance flags are easier to use with buildx
	baseImage := frontendNginxBaseImage
	localImage := "localhost:5000/nginx-attestation:1.27.0-bookworm"
	patchedImage := "localhost:5000/nginx-attestation:1.27.0-bookworm-patched"

	// Copy image to local registry
	t.Logf("Copying %s to %s", baseImage, localImage)
	copyCmd := exec.Command("oras", "cp", baseImage, localImage)
	output, err := copyCmd.CombinedOutput()
	require.NoErrorf(t, err, "oras cp failed:\n%s", string(output))
	defer removeLocalImage(t, localImage)
	defer removeLocalImage(t, patchedImage)

	// Create temp directory
	tempDir, err := os.MkdirTemp("", "copa-frontend-attestation-*")
	require.NoError(t, err, "failed to create temp directory")
	defer os.RemoveAll(tempDir)

	// Run Trivy scan to generate vulnerability report
	reportFile := filepath.Join(tempDir, "report.json")
	t.Logf("Scanning %s with Trivy to generate report", localImage)

	trivyCmd := exec.Command("trivy", "image",
		"--format", "json",
		outputFlag, reportFile,
		"--quiet",
		"--no-progress",
		"--insecure",
		localImage)

	trivyOutput, err := trivyCmd.CombinedOutput()
	if err != nil {
		t.Logf("Trivy scan output: %s", string(trivyOutput))
		require.NoError(t, err, "failed to run trivy scan")
	}

	// Get bridge gateway IP for BuildKit to access the registry
	bridgeGateway := os.Getenv("DOCKER_BRIDGE_GATEWAY")
	if bridgeGateway == "" {
		bridgeGateway = defaultBridgeGateway
	}

	// Get the frontend image reference that BuildKit can access
	frontendImageRef := strings.Replace(frontendImage, "localhost:5000", fmt.Sprintf("%s:5000", bridgeGateway), 1)
	localImageRef := strings.Replace(localImage, "localhost:5000", fmt.Sprintf("%s:5000", bridgeGateway), 1)

	// Create Dockerfile with syntax directive pointing to Copa frontend
	// The syntax directive tells BuildKit to use the Copa frontend
	dockerfilePath := filepath.Join(tempDir, "Dockerfile")
	dockerfileContent := fmt.Sprintf("# syntax=%s\n", frontendImageRef)
	err = os.WriteFile(dockerfilePath, []byte(dockerfileContent), 0o600)
	require.NoError(t, err, "failed to create Dockerfile")

	// Create or get a buildx builder with insecure registry support
	builderName := "copa-attestation-test-builder"

	// Remove existing builder if it exists
	_ = exec.Command("docker", "buildx", "rm", builderName).Run()

	// Create buildkitd.toml config for insecure registries
	configContent := fmt.Sprintf(`[registry."localhost:5000"]
  http = true
  insecure = true

[registry."%s:5000"]
  http = true
  insecure = true`, bridgeGateway)

	configFile := filepath.Join(tempDir, "buildkitd.toml")
	err = os.WriteFile(configFile, []byte(configContent), 0o600)
	require.NoError(t, err, "failed to create buildkitd config")

	// Create new builder with insecure registry config
	createCmd := exec.Command("docker", "buildx", "create", "--name", builderName,
		"--driver", "docker-container",
		"--driver-opt", "network=host",
		"--config", configFile)
	createOutput, err := createCmd.CombinedOutput()
	require.NoError(t, err, fmt.Sprintf("failed to create buildx builder: %s", string(createOutput)))
	defer func() {
		_ = exec.Command("docker", "buildx", "rm", builderName).Run()
	}()

	// Bootstrap the builder
	bootstrapCmd := exec.Command("docker", "buildx", "inspect", "--bootstrap", builderName)
	bootstrapOutput, err := bootstrapCmd.CombinedOutput()
	require.NoError(t, err, fmt.Sprintf("failed to bootstrap buildx builder: %s", string(bootstrapOutput)))

	// Run docker buildx build with SBOM and provenance enabled
	// Note: We use # syntax directive in Dockerfile instead of --build-arg BUILDKIT_SYNTAX
	// because --build-arg BUILDKIT_SYNTAX doesn't work well with --build-context
	t.Logf("Running docker buildx build with --sbom=true --provenance=true")
	buildArgs := []string{
		"buildx", buildCommand,
		"--builder", builderName,
		"--build-arg", fmt.Sprintf("image=%s", localImageRef),
		"--build-arg", "report=report.json",
		"--build-context", fmt.Sprintf("report=%s", tempDir),
		"--sbom=true",
		"--provenance=true",
		outputFlag, fmt.Sprintf("type=image,name=%s,push=true", patchedImage),
		tempDir,
	}

	t.Logf("Build command: docker %v", buildArgs)
	buildCmd := exec.Command("docker", buildArgs...)
	buildOutput, err := buildCmd.CombinedOutput()
	if err != nil {
		t.Logf("Build output: %s", string(buildOutput))
	}
	require.NoError(t, err, fmt.Sprintf("docker buildx build failed: %s", string(buildOutput)))

	t.Logf("Patched image with attestations pushed to %s", patchedImage)

	// Verify attestations exist using docker buildx imagetools inspect
	t.Log("Verifying attestations using docker buildx imagetools inspect")
	inspectCmd := exec.Command("docker", "buildx", "imagetools", "inspect", patchedImage, "--raw")
	inspectOutput, err := inspectCmd.CombinedOutput()
	require.NoError(t, err, fmt.Sprintf("failed to inspect image: %s", string(inspectOutput)))

	inspectStr := string(inspectOutput)
	t.Logf("Image index manifest: %s", inspectStr)

	// Check for attestation manifest (platform: unknown/unknown with attestation-manifest annotation)
	require.Contains(t, inspectStr, "attestation-manifest",
		"Expected attestation manifest in image index, but none found")

	// Extract the attestation manifest digest to inspect its contents
	// The attestation manifest contains the actual SBOM and provenance references
	type manifestEntry struct {
		Digest      string            `json:"digest"`
		Annotations map[string]string `json:"annotations"`
	}
	type imageIndex struct {
		Manifests []manifestEntry `json:"manifests"`
	}

	var idx imageIndex
	err = json.Unmarshal(inspectOutput, &idx)
	require.NoError(t, err, "failed to parse image index")

	// Find the attestation manifest
	var attestationDigest string
	for _, m := range idx.Manifests {
		if m.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
			attestationDigest = m.Digest
			break
		}
	}
	require.NotEmpty(t, attestationDigest, "attestation manifest not found in image index")

	// Inspect the attestation manifest to verify SBOM and provenance
	attestationRef := fmt.Sprintf("%s@%s", patchedImage, attestationDigest)
	t.Logf("Inspecting attestation manifest: %s", attestationRef)
	attestInspectCmd := exec.Command("docker", "buildx", "imagetools", "inspect", attestationRef, "--raw")
	attestInspectOutput, err := attestInspectCmd.CombinedOutput()
	require.NoError(t, err, fmt.Sprintf("failed to inspect attestation manifest: %s", string(attestInspectOutput)))

	attestStr := string(attestInspectOutput)
	t.Logf("Attestation manifest: %s", attestStr)

	// Check for SBOM predicate type in attestation manifest layers
	require.Contains(t, attestStr, "spdx.dev/Document",
		"Expected SBOM attestation (spdx.dev/Document) but none found in attestation manifest")

	// Check for SLSA provenance predicate type
	require.Contains(t, attestStr, "slsa.dev/provenance",
		"Expected SLSA provenance attestation but none found in attestation manifest")

	t.Log("Successfully verified SBOM and provenance attestations on patched image")
}
