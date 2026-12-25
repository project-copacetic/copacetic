package connhelpers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"

	"github.com/containerd/errdefs"
	"github.com/cpuguy83/go-docker/transport"
	"github.com/cpuguy83/go-docker/version"
	dockerconfig "github.com/docker/cli/cli/config"
	dockercontext "github.com/docker/cli/cli/context/docker"
	"github.com/docker/cli/cli/context/store"
	"github.com/moby/buildkit/client/connhelper"
	dockerclient "github.com/moby/moby/client"
	log "github.com/sirupsen/logrus"
)

func init() {
	connhelper.Register("docker", Docker)
}

// Docker returns a buildkit connection helper for connecting to a docker daemon.
func Docker(u *url.URL) (*connhelper.ConnectionHelper, error) {
	return &connhelper.ConnectionHelper{
		ContextDialer: func(ctx context.Context, _ string) (net.Conn, error) {
			tr, err := getDockerTransport(path.Join(u.Host, u.Path))
			if err != nil {
				return nil, err
			}
			return tr.DoRaw(ctx, http.MethodPost, version.Join(ctx, "/grpc"), transport.WithUpgrade("h2c"))
		},
	}, nil
}

func getDockerTransport(addr string) (transport.Doer, error) {
	if addr == "" {
		addr = os.Getenv("DOCKER_HOST")
	}
	if addr == "" {
		var err error
		addr, err = AddrFromDockerContext()
		if err != nil {
			if errors.Is(err, errNoDockerContext) {
				return transport.DefaultTransport()
			}
			return nil, fmt.Errorf("error getting docker context: %w", err)
		}
	}

	if !strings.Contains(addr, ":/") {
		// This is probably a docker context name
		contextAddr, err := addrFromContext(addr)
		switch {
		case err == nil:
			addr = contextAddr
		case filepath.IsAbs(addr):
			// docker:///var/run/docker.sock names the daemon's socket.
			log.WithError(err).WithField("address", addr).Debug("Not a docker context, using it as a unix socket path")
			addr = "unix://" + addr
		default:
			return nil, fmt.Errorf("docker address %q is neither a connection string nor a usable docker context: %w", addr, err)
		}
	}
	return transport.FromConnectionString(addr)
}

// NewDockerClient returns a client for the daemon the docker CLI would use:
// DOCKER_HOST, then DOCKER_CONTEXT, then the current docker context. Image
// lookups and image loading must both use it, so that they mean one image store.
func NewDockerClient() (*dockerclient.Client, error) {
	if os.Getenv(dockerclient.EnvOverrideHost) == "" {
		if cli, err := dockerContextClient(); cli != nil || err != nil {
			return cli, err
		}
	}
	return dockerclient.New(dockerclient.FromEnv)
}

// CheckDockerContext returns an error if the selected docker context cannot be used.
// It does not connect to the daemon, which need not run for an image in a registry.
func CheckDockerContext() error {
	if os.Getenv(dockerclient.EnvOverrideHost) != "" {
		return nil
	}
	cli, err := dockerContextClient()
	if cli == nil || err != nil {
		return err
	}
	return cli.Close()
}

// dockerContextClient returns a client for the selected docker context, or nil for
// the default context.
func dockerContextClient() (*dockerclient.Client, error) {
	opts, err := dockerContextOpts()
	if opts == nil || err != nil {
		return nil, err
	}
	cli, err := dockerclient.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("the selected docker context cannot be used: %w", err)
	}
	return cli, nil
}

// dockerContextOpts returns the client options of the selected docker context, with
// its TLS certificates or SSH connection, or nil for the default context. Another
// daemon can have a different image of the same name, so a context that cannot be
// used is an error. The exception is a current context that does not exist: its name
// often comes with a config.json that was copied for its registry credentials.
func dockerContextOpts() ([]dockerclient.Opt, error) {
	name := os.Getenv("DOCKER_CONTEXT")
	explicit := name != ""
	if name == "default" {
		return nil, nil
	}
	dir := os.Getenv(dockerconfig.EnvOverrideConfigDir)
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			if explicit {
				return nil, fmt.Errorf("docker context %q: cannot find the docker configuration: %w", name, err)
			}
			log.WithError(err).Debug("Cannot find the docker configuration, using the default docker endpoint")
			return nil, nil
		}
		dir = filepath.Join(home, ".docker")
	}
	if !explicit {
		config, err := dockerconfig.Load(dir)
		if err != nil {
			log.WithError(err).Warn("Cannot read the docker configuration, using the default docker endpoint")
			return nil, nil
		}
		name = config.CurrentContext
	}
	if name == "" || name == "default" {
		return nil, nil
	}

	contexts := store.New(filepath.Join(dir, "contexts"), store.NewConfig(
		func() any { return &map[string]any{} },
		store.EndpointTypeGetter(dockercontext.DockerEndpoint, func() any { return &dockercontext.EndpointMeta{} }),
	))
	metadata, err := contexts.GetMetadata(name)
	if errdefs.IsNotFound(err) && !explicit {
		log.WithError(err).Warnf("The current docker context %q does not exist, using the default docker endpoint", name)
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("docker context %q: %w", name, err)
	}
	meta, err := dockercontext.EndpointFromContext(metadata)
	if err != nil {
		return nil, fmt.Errorf("docker context %q: %w", name, err)
	}
	endpoint, err := dockercontext.WithTLSData(contexts, name, meta)
	if err != nil {
		return nil, fmt.Errorf("docker context %q: %w", name, err)
	}
	opts, err := endpoint.ClientOpts()
	if err != nil {
		return nil, fmt.Errorf("docker context %q: %w", name, err)
	}
	return opts, nil
}

var errNoDockerContext = fmt.Errorf("no docker context found")

func addrFromContext(name string) (string, error) {
	cmd := exec.Command("docker", "context", "inspect", name, "--format", "{{.Endpoints.docker.Host}}")

	out, err := cmd.CombinedOutput()
	if err != nil {
		out := string(out)
		return "", fmt.Errorf("error inspecting docker context %q: %w: %s", name, err, out)
	}

	addr := strings.TrimSpace(string(out))
	return addr, nil
}

func AddrFromDockerContext() (_ string, retErr error) {
	if v := os.Getenv("DOCKER_CONTEXT"); v != "" {
		// context is defiend in the env, no need to scan for it
		return addrFromContext(v)
	}

	cmd := exec.Command("docker", "context", "ls", "--format", "json")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("error creating stdout pipe: %w", err)
	}
	defer stdout.Close()

	stderr := bytes.NewBuffer(nil)
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("error starting docker context ls: %w", err)
	}

	defer func() {
		err := cmd.Wait()
		if retErr == nil {
			retErr = err
			return
		}
		retErr = fmt.Errorf("%w: %w: %s", err, retErr, stderr)
	}()

	type contextEntry struct {
		Endpoint string `json:"DockerEndpoint"`
		Current  bool   `json:"Current"`
	}

	var entry contextEntry

	dec := json.NewDecoder(stdout)
	for {
		if err := dec.Decode(&entry); err != nil {
			if err == io.EOF {
				return "", errNoDockerContext
			}
			return "", fmt.Errorf("error decoding docker context ls output: %w", err)
		}

		if entry.Current {
			return entry.Endpoint, nil
		}
	}
}
