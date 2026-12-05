// Package types holds the data types shared by every Gocker package.
//
// It depends only on the standard library so that any package can import it
// without creating cycles. The JSON tags define the on-disk format of
// config.json and state.json: change them only with a migration plan.
package types

import "time"

// Status is the lifecycle state of a container:
// created → running → (paused) → stopped → removed.
type Status string

const (
	StatusCreated Status = "created"
	StatusRunning Status = "running"
	StatusPaused  Status = "paused"
	StatusStopped Status = "stopped"
)

// Network modes accepted by ContainerConfig.NetworkMode.
const (
	// NetworkNone gives the container a new network namespace with only lo.
	NetworkNone = "none"
	// NetworkHost shares the host network namespace (no CLONE_NEWNET).
	NetworkHost = "host"
	// NetworkBridge attaches the container to the gocker0 bridge (phase 4).
	NetworkBridge = "bridge"
)

// Resources are the cgroup v2 limits of a container. Zero means unlimited.
type Resources struct {
	// MemoryBytes is written to memory.max (and 0 to memory.swap.max).
	MemoryBytes int64 `json:"memoryBytes,omitempty"`
	// NanoCPUs is the CPU quota in billionths of a CPU (0.5 CPU = 500000000),
	// written to cpu.max as "<quota> 100000".
	NanoCPUs int64 `json:"nanoCpus,omitempty"`
	// PidsLimit is written to pids.max.
	PidsLimit int64 `json:"pidsLimit,omitempty"`
}

// PortMapping publishes a container port on the host (-p 8080:80/tcp).
type PortMapping struct {
	HostPort      uint16 `json:"hostPort"`
	ContainerPort uint16 `json:"containerPort"`
	// Protocol is "tcp" or "udp".
	Protocol string `json:"protocol"`
}

// VolumeMount is a bind mount from the host into the container: a host
// directory (-v /src:/dst[:ro]) or a named volume (-v name:/dst[:ro]).
type VolumeMount struct {
	// Name is the named volume ("data" in -v data:/dst), empty for a host
	// path. Source is then <root>/volumes/<name>/_data (phase 5).
	Name string `json:"name,omitempty"`
	// Source is an absolute host path.
	Source string `json:"source"`
	// Destination is an absolute path inside the container.
	Destination string `json:"destination"`
	ReadOnly    bool   `json:"readOnly,omitempty"`
}

// ContainerConfig is what the user asked for. It is written once to
// containers/<id>/config.json when the container is created and never changes.
type ContainerConfig struct {
	// ID is 64 lowercase hex characters; the first 12 are the short ID.
	ID   string `json:"id"`
	Name string `json:"name"`

	// Image is the reference as typed by the user ("nginx"), empty when RootfsDir is used.
	Image string `json:"image,omitempty"`
	// ImageDigest is the manifest digest of the resolved image (phase 3).
	ImageDigest string `json:"imageDigest,omitempty"`
	// DiffIDs are the image layers, bottom to top (rootfs.diff_ids order, phase 3).
	DiffIDs []string `json:"diffIds,omitempty"`
	// RootfsDir, when set, is a host directory used directly as the container
	// root (bind-mounted, no OverlayFS). Used by `run --rootfs` and tests.
	RootfsDir string `json:"rootfsDir,omitempty"`

	// Args is the final argv (image Entrypoint + Cmd, or the user command).
	// Args[0] is resolved against the container PATH after pivot_root.
	Args []string `json:"args"`
	// Env is the full environment of the process, KEY=VALUE.
	Env []string `json:"env,omitempty"`
	// WorkingDir is the initial directory inside the container ("/" if empty).
	WorkingDir string `json:"workingDir,omitempty"`
	// User is "", "name", "uid", "uid:gid" or "name:group", resolved by init
	// against the container's /etc/passwd and /etc/group (phase 3).
	User     string `json:"user,omitempty"`
	Hostname string `json:"hostname"`
	// StopSignal is sent by `gocker stop` before the timeout ("SIGQUIT",
	// "15"...); empty means SIGTERM. Comes from the image config (phase 3).
	StopSignal string `json:"stopSignal,omitempty"`

	// TTY allocates a pseudo-terminal (-t); Interactive keeps stdin open (-i).
	TTY         bool `json:"tty,omitempty"`
	Interactive bool `json:"interactive,omitempty"`
	// Detach runs the container in the background under a shim (-d, phase 2).
	Detach bool `json:"detach,omitempty"`
	// Init keeps gocker init as PID 1 to reap zombies and relay signals (--init, phase 2).
	Init bool `json:"init,omitempty"`
	// AutoRemove deletes the container once it has stopped (--rm). The
	// supervisor (shim.Run, detached or in the foreground CLI) removes it.
	AutoRemove bool `json:"autoRemove,omitempty"`

	// NetworkMode is NetworkNone, NetworkHost or NetworkBridge.
	NetworkMode string        `json:"networkMode"`
	Ports       []PortMapping `json:"ports,omitempty"`
	Volumes     []VolumeMount `json:"volumes,omitempty"`
	Resources   Resources     `json:"resources"`

	// Security (phase 5). The zero value is the secure default: Docker's 14
	// capabilities, no_new_privs set, the default seccomp filter.
	//
	// CapAdd and CapDrop adjust the default capability set ("CAP_NET_ADMIN",
	// "ALL"), like --cap-add / --cap-drop.
	CapAdd  []string `json:"capAdd,omitempty"`
	CapDrop []string `json:"capDrop,omitempty"`
	// Seccomp is "" (default filter) or "unconfined" (--security-opt seccomp=unconfined).
	Seccomp string `json:"seccomp,omitempty"`
	// AllowNewPrivileges leaves no_new_privs unset, so setuid binaries and
	// file capabilities work (--security-opt no-new-privileges=false).
	AllowNewPrivileges bool `json:"allowNewPrivileges,omitempty"`

	CreatedAt time.Time `json:"createdAt"`
}

// ShortID returns the 12-character form of the container ID.
func (c *ContainerConfig) ShortID() string {
	if len(c.ID) > 12 {
		return c.ID[:12]
	}
	return c.ID
}

// ContainerState is the current state of a container, rewritten atomically
// (temp file + rename, under flock) to containers/<id>/state.json.
type ContainerState struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status Status `json:"status"`

	// Pid is the host PID of the container's PID 1, 0 when not running.
	Pid int `json:"pid"`
	// PidStartTime is field 22 of /proc/<pid>/stat, used to detect PID reuse.
	PidStartTime uint64 `json:"pidStartTime,omitempty"`
	// ShimPid is the host PID of the monitoring shim (or foreground CLI).
	ShimPid       int    `json:"shimPid"`
	ShimStartTime uint64 `json:"shimStartTime,omitempty"`

	IP string `json:"ip,omitempty"`

	// ExitCode is nil until the container has stopped. A process killed by
	// signal N reports 128+N, like a shell.
	ExitCode  *int   `json:"exitCode"`
	OOMKilled bool   `json:"oomKilled"`
	Error     string `json:"error,omitempty"`

	CreatedAt  time.Time `json:"createdAt"`
	StartedAt  time.Time `json:"startedAt,omitempty"`
	FinishedAt time.Time `json:"finishedAt,omitempty"`
}

// NetworkAttachment describes a container attached to the bridge (phase 4).
type NetworkAttachment struct {
	IP        string `json:"ip"`
	PrefixLen int    `json:"prefixLen"`
	Gateway   string `json:"gateway"`
	HostVeth  string `json:"hostVeth"`
}

// Stats is a snapshot of a container's cgroup counters (phase 2).
type Stats struct {
	MemoryCurrent int64 `json:"memoryCurrent"`
	// MemoryMax is 0 when memory.max is "max".
	MemoryMax    int64 `json:"memoryMax"`
	CPUUsageUsec int64 `json:"cpuUsageUsec"`
	PidsCurrent  int64 `json:"pidsCurrent"`
	OOMKills     int64 `json:"oomKills"`
}

// ImageConfig is the subset of the OCI image config used to run a container (phase 3).
type ImageConfig struct {
	Env        []string `json:"env,omitempty"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
	WorkingDir string   `json:"workingDir,omitempty"`
	User       string   `json:"user,omitempty"`
	StopSignal string   `json:"stopSignal,omitempty"`
}

// Image is an image stored locally (phase 3).
type Image struct {
	// Repository is normalised, e.g. "docker.io/library/alpine".
	Repository     string `json:"repository"`
	Tag            string `json:"tag"`
	ManifestDigest string `json:"manifestDigest"`
	ConfigDigest   string `json:"configDigest"`
	// DiffIDs are the uncompressed layer digests, bottom to top.
	DiffIDs []string    `json:"diffIds"`
	Config  ImageConfig `json:"config"`
	// Size is the sum of the compressed layer sizes, in bytes.
	Size     int64     `json:"size"`
	Platform string    `json:"platform"`
	Created  time.Time `json:"created"`
}
