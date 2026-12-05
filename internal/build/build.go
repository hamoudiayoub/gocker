package build

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	securejoin "github.com/cyphar/filepath-securejoin"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/image"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/shim"
	"github.com/hamoudiayoub/gocker/internal/storage"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// defaultPath is the PATH of RUN steps when the image sets none.
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// Options of Build.
type Options struct {
	// ContextDir is the build context: COPY and ADD sources are inside it.
	ContextDir string
	// Dockerfile is the Dockerfile path; empty means <ContextDir>/Dockerfile.
	Dockerfile string
	// Tag names the result ("name:tag"); required.
	Tag string
	// Network is the network mode of RUN steps (default bridge).
	Network string
	// BuildArgs override ARG defaults (--build-arg K=V).
	BuildArgs map[string]string
	// Out receives the build output.
	Out io.Writer
}

// builder is the state of one build.
type builder struct {
	opts    Options
	ctx     context.Context
	images  *image.Store
	layers  *storage.Store
	store   *container.Store
	tmp     string // temporary layer tars
	base    *types.Image
	diffIDs []string
	newLay  []image.LayerBlob
	cfg     types.ImageConfig
	args    map[string]string
	from    bool
	setEP   bool // ENTRYPOINT set by this Dockerfile: the base CMD is dropped
}

// Build builds the image described by the Dockerfile and stores it under
// opts.Tag.
func Build(ctx context.Context, opts Options) (*types.Image, error) {
	if opts.Tag == "" {
		return nil, errors.New("build: a tag is required (-t name:tag)")
	}
	if _, err := image.ParseReference(opts.Tag); err != nil {
		return nil, fmt.Errorf("build: invalid tag: %w", err)
	}
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if opts.Network == "" {
		opts.Network = types.NetworkBridge
	}
	ctxDir, err := filepath.Abs(opts.ContextDir)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(ctxDir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("build: context %s is not a directory", opts.ContextDir)
	}
	opts.ContextDir = ctxDir
	if opts.Dockerfile == "" {
		opts.Dockerfile = filepath.Join(ctxDir, "Dockerfile")
	}
	f, err := os.Open(opts.Dockerfile)
	if err != nil {
		return nil, fmt.Errorf("build: %w", err)
	}
	instructions, err := Parse(f)
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("build: %s: %w", opts.Dockerfile, err)
	}

	if err := os.MkdirAll(paths.Root(), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(paths.Root(), ".build-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	b := &builder{
		opts: opts, ctx: ctx, images: image.Default(), layers: storage.Default(),
		store: container.NewStore(paths.ContainersDir()), tmp: tmp, args: map[string]string{},
	}
	for i, ins := range instructions {
		fmt.Fprintf(opts.Out, "Step %d/%d : %s %s\n", i+1, len(instructions), ins.Cmd, ins.Raw)
		if err := b.step(ins); err != nil {
			return nil, fmt.Errorf("build: line %d: %s: %w", ins.Line, ins.Cmd, err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if !b.from {
		return nil, errors.New("build: the Dockerfile has no FROM")
	}
	img, err := b.images.Commit(opts.Tag, b.base, b.newLay, b.cfg)
	if err != nil {
		return nil, fmt.Errorf("build: %w", err)
	}
	fmt.Fprintf(opts.Out, "Successfully built %s\nSuccessfully tagged %s\n", shortID(img.ConfigDigest), opts.Tag)
	return img, nil
}

func shortID(digest string) string {
	h := strings.TrimPrefix(digest, "sha256:")
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// lookup resolves a variable for expansion: ENV first, then ARG.
func (b *builder) lookup(name string) (string, bool) {
	for i := len(b.cfg.Env) - 1; i >= 0; i-- {
		if k, v, ok := strings.Cut(b.cfg.Env[i], "="); ok && k == name {
			return v, true
		}
	}
	v, ok := b.args[name]
	return v, ok
}

func (b *builder) expand(s string) string { return expand(s, b.lookup) }

func (b *builder) step(ins Instruction) error {
	if !b.from && ins.Cmd != "FROM" && ins.Cmd != "ARG" {
		return errors.New("the first instruction must be FROM (or ARG)")
	}
	switch ins.Cmd {
	case "FROM":
		return b.fromStep(ins)
	case "RUN":
		return b.runStep(ins)
	case "COPY", "ADD":
		return b.copyStep(ins)
	case "ENV":
		kv, err := parseKeyValues(ins.Raw)
		if err != nil {
			return err
		}
		for _, p := range kv {
			b.setEnv(p[0], b.expand(p[1]))
		}
	case "ARG":
		kv, err := parseKeyValues(ins.Raw)
		if err != nil {
			return err
		}
		for _, p := range kv {
			v := p[1]
			if over, ok := b.opts.BuildArgs[p[0]]; ok {
				v = over
			}
			b.args[p[0]] = v
		}
	case "WORKDIR":
		dir := b.expand(ins.Raw)
		if !path.IsAbs(dir) {
			dir = path.Join(b.workdir(), dir)
		}
		b.cfg.WorkingDir = path.Clean(dir)
		return b.addDirLayer(b.cfg.WorkingDir)
	case "USER":
		b.cfg.User = b.expand(ins.Raw)
	case "STOPSIGNAL":
		b.cfg.StopSignal = b.expand(ins.Raw)
	case "CMD":
		b.cfg.Cmd = commandForm(ins)
	case "ENTRYPOINT":
		b.cfg.Entrypoint = commandForm(ins)
		if !b.setEP {
			b.setEP = true
			b.cfg.Cmd = nil // like Docker: a new ENTRYPOINT resets the inherited CMD
		}
	case "EXPOSE", "LABEL", "MAINTAINER", "VOLUME":
		fmt.Fprintf(b.opts.Out, " ---> %s is accepted and ignored\n", ins.Cmd)
	default:
		return fmt.Errorf("unsupported instruction %s", ins.Cmd)
	}
	return nil
}

// commandForm is the argv of RUN, CMD or ENTRYPOINT.
func commandForm(ins Instruction) []string {
	if ins.JSON {
		return ins.Args
	}
	return []string{"/bin/sh", "-c", ins.Raw}
}

func (b *builder) workdir() string {
	if b.cfg.WorkingDir == "" {
		return "/"
	}
	return b.cfg.WorkingDir
}

func (b *builder) setEnv(k, v string) {
	for i, kv := range b.cfg.Env {
		if key, _, _ := strings.Cut(kv, "="); key == k {
			b.cfg.Env[i] = k + "=" + v
			return
		}
	}
	b.cfg.Env = append(b.cfg.Env, k+"="+v)
}

func (b *builder) fromStep(ins Instruction) error {
	if b.from {
		return errors.New("multi-stage builds are not supported (a second FROM)")
	}
	b.from = true
	if len(ins.Args) == 3 && strings.EqualFold(ins.Args[1], "AS") {
		ins.Args = ins.Args[:1]
	}
	if len(ins.Args) != 1 {
		return errors.New("want FROM <image> [AS <name>]")
	}
	ref := b.expand(ins.Args[0])
	if ref == "scratch" {
		return nil
	}
	img, err := b.images.Get(ref)
	if errors.Is(err, image.ErrNotFound) {
		img, err = b.images.Pull(b.ctx, ref, image.PullOptions{Progress: b.opts.Out})
	}
	if err != nil {
		return err
	}
	b.base = img
	b.diffIDs = append([]string(nil), img.DiffIDs...)
	b.cfg = types.ImageConfig{
		Env:        append([]string(nil), img.Config.Env...),
		Entrypoint: append([]string(nil), img.Config.Entrypoint...),
		Cmd:        append([]string(nil), img.Config.Cmd...),
		WorkingDir: img.Config.WorkingDir,
		User:       img.Config.User,
		StopSignal: img.Config.StopSignal,
	}
	fmt.Fprintf(b.opts.Out, " ---> %s\n", shortID(img.ConfigDigest))
	return nil
}

// runStep runs the command in a temporary container of the image built so
// far and commits what it changed as a new layer.
func (b *builder) runStep(ins Instruction) error {
	if len(b.diffIDs) == 0 {
		return errors.New("RUN needs a base image or a previous layer (FROM scratch has none)")
	}
	id, err := container.NewID()
	if err != nil {
		return err
	}
	env := append([]string(nil), b.cfg.Env...)
	hasPath := false
	for _, kv := range env {
		hasPath = hasPath || strings.HasPrefix(kv, "PATH=")
	}
	if !hasPath {
		env = append([]string{"PATH=" + defaultPath}, env...)
	}
	for k, v := range b.args { // ARG values are visible to RUN, like Docker
		if _, set := b.lookupEnvOnly(k); !set {
			env = append(env, k+"="+v)
		}
	}
	cfg := &types.ContainerConfig{
		ID: id, Name: "build-" + id[:12], Image: "build:" + b.opts.Tag, DiffIDs: append([]string(nil), b.diffIDs...),
		Args: commandForm(ins), Env: env, WorkingDir: b.cfg.WorkingDir, User: b.cfg.User,
		Hostname: id[:12], NetworkMode: b.opts.Network, CreatedAt: time.Now().UTC(),
	}
	if _, err := b.store.Create(cfg); err != nil {
		return err
	}
	defer shim.Remove(id)
	fmt.Fprintf(b.opts.Out, " ---> Running in %s\n", id[:12])
	code, err := shim.Run(shim.Options{ID: id, Stdout: b.opts.Out, Stderr: b.opts.Out})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("the command %q returned a non-zero code: %d", strings.Join(cfg.Args, " "), code)
	}
	return b.commitLayer(func(w io.Writer) (int, error) { return b.layers.DiffTar(id, w) })
}

func (b *builder) lookupEnvOnly(k string) (string, bool) {
	for _, kv := range b.cfg.Env {
		if key, v, _ := strings.Cut(kv, "="); key == k {
			return v, true
		}
	}
	return "", false
}

// commitLayer writes a layer tar with write, extracts it into the layer
// store and appends it to the image. A layer with no entry is skipped.
func (b *builder) commitLayer(write func(io.Writer) (int, error)) error {
	f, err := os.CreateTemp(b.tmp, "layer-*.tar")
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := write(io.MultiWriter(f, h))
	if err != nil {
		return err
	}
	if n == 0 {
		fmt.Fprintln(b.opts.Out, " ---> no change, no layer")
		return nil
	}
	diffID := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := b.layers.ExtractLayer(diffID, f); err != nil {
		return err
	}
	b.diffIDs = append(b.diffIDs, diffID)
	b.newLay = append(b.newLay, image.LayerBlob{DiffID: diffID, Path: f.Name()})
	fmt.Fprintf(b.opts.Out, " ---> layer %s\n", shortID(diffID))
	return nil
}

// existsInLayers reports whether the image built so far has a directory at
// p (an absolute path): checked in the extracted layers from the top down,
// a whiteout hiding it.
func (b *builder) existsInLayers(p string) bool {
	rel := strings.TrimPrefix(path.Clean(p), "/")
	if rel == "" {
		return true
	}
	for i := len(b.diffIDs) - 1; i >= 0; i-- {
		fi, err := os.Lstat(filepath.Join(b.layers.LayerPath(b.diffIDs[i]), filepath.FromSlash(rel)))
		if err != nil {
			continue
		}
		if fi.Mode()&fs.ModeCharDevice != 0 { // OverlayFS whiteout
			return false
		}
		return fi.IsDir()
	}
	return false
}

// dirEntries returns tar entries for the directories of p (an absolute
// path) that the image does not have yet, parents first.
func (b *builder) dirEntries(p string) []*tar.Header {
	var hdrs []*tar.Header
	cur := "/"
	for _, part := range strings.Split(strings.Trim(path.Clean(p), "/"), "/") {
		if part == "" {
			continue
		}
		cur = path.Join(cur, part)
		if !b.existsInLayers(cur) {
			hdrs = append(hdrs, &tar.Header{
				Name: strings.TrimPrefix(cur, "/") + "/", Typeflag: tar.TypeDir, Mode: 0o755,
				ModTime: time.Now().UTC(), Format: tar.FormatPAX,
			})
		}
	}
	return hdrs
}

// addDirLayer creates directory p (WORKDIR) in a new layer if missing.
func (b *builder) addDirLayer(p string) error {
	hdrs := b.dirEntries(p)
	return b.commitLayer(func(w io.Writer) (int, error) {
		tw := tar.NewWriter(w)
		for _, h := range hdrs {
			if err := tw.WriteHeader(h); err != nil {
				return 0, err
			}
		}
		return len(hdrs), tw.Close()
	})
}

// copyStep copies files of the build context into a new layer.
func (b *builder) copyStep(ins Instruction) error {
	args := ins.Args
	if len(args) > 0 && strings.HasPrefix(args[0], "--") {
		return fmt.Errorf("option %s is not supported (e.g. --chown)", args[0])
	}
	if len(args) < 2 {
		return errors.New("want <src>... <dest>")
	}
	srcs, destRaw := args[:len(args)-1], b.expand(args[len(args)-1])
	dest := destRaw
	if !path.IsAbs(dest) {
		dest = path.Join(b.workdir(), dest)
	}
	var files []string // absolute paths inside the context
	for _, s := range srcs {
		s = b.expand(s)
		if ins.Cmd == "ADD" && (strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")) {
			return errors.New("ADD from a URL is not supported")
		}
		matches, err := b.contextGlob(s)
		if err != nil {
			return err
		}
		files = append(files, matches...)
	}
	destIsDir := strings.HasSuffix(destRaw, "/") || len(files) > 1
	if len(files) == 1 {
		if fi, err := os.Lstat(files[0]); err == nil && fi.IsDir() {
			destIsDir = true
		}
	}
	dirOfFirst := dest
	if !destIsDir {
		dirOfFirst = path.Dir(dest)
	}
	parents := b.dirEntries(dirOfFirst)
	return b.commitLayer(func(w io.Writer) (int, error) {
		tw := tar.NewWriter(w)
		n := 0
		for _, h := range parents {
			if err := tw.WriteHeader(h); err != nil {
				return 0, err
			}
			n++
		}
		for _, src := range files {
			fi, err := os.Lstat(src)
			if err != nil {
				return 0, err
			}
			target := dest
			if fi.IsDir() {
				// The contents of a directory are copied, not the directory itself.
				err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
					if err != nil {
						return err
					}
					rel, _ := filepath.Rel(src, p)
					if rel == "." {
						return nil
					}
					n++
					return addFile(tw, p, path.Join(target, filepath.ToSlash(rel)))
				})
				if err != nil {
					return 0, err
				}
				continue
			}
			if destIsDir {
				target = path.Join(dest, filepath.Base(src))
			}
			if err := addFile(tw, src, target); err != nil {
				return 0, err
			}
			n++
		}
		return n, tw.Close()
	})
}

// contextGlob resolves a COPY source (a path or a glob) inside the build
// context; a source escaping the context is an error.
func (b *builder) contextGlob(src string) ([]string, error) {
	ctx := b.opts.ContextDir
	if strings.ContainsAny(src, "*?[") {
		matches, err := filepath.Glob(filepath.Join(ctx, filepath.FromSlash(path.Clean("/"+src))))
		if err != nil {
			return nil, err
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("no source file matches %q", src)
		}
		for _, m := range matches {
			if rel, err := filepath.Rel(ctx, m); err != nil || strings.HasPrefix(rel, "..") {
				return nil, fmt.Errorf("source %q is outside the build context", src)
			}
		}
		return matches, nil
	}
	p, err := securejoin.SecureJoin(ctx, src)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(p); err != nil {
		return nil, fmt.Errorf("source %q: %w", src, err)
	}
	return []string{p}, nil
}

// addFile writes host file p as the image path target (absolute), owned by
// root, keeping its mode and modification time; symlinks are copied as
// links.
func addFile(tw *tar.Writer, p, target string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	link := ""
	if fi.Mode()&fs.ModeSymlink != 0 {
		if link, err = os.Readlink(p); err != nil {
			return err
		}
	}
	hdr, err := tar.FileInfoHeader(fi, link)
	if err != nil {
		return err
	}
	hdr.Name = strings.TrimPrefix(path.Clean(target), "/")
	if fi.IsDir() {
		hdr.Name += "/"
	}
	hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname = 0, 0, "", ""
	hdr.Format = tar.FormatPAX
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if fi.Mode().IsRegular() {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := io.Copy(tw, f); err != nil {
			return err
		}
	}
	return nil
}
