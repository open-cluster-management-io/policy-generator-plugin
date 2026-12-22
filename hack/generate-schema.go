package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/invopop/jsonschema"

	"open-cluster-management.io/policy-generator-plugin/internal"
)

func main() {
	schema, err := pluginSchema()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")

	if err := enc.Encode(schema); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// pluginSchema reflects Plugin and fills descriptions from the Go field comments.
func pluginSchema() (*jsonschema.Schema, error) {
	root, err := moduleRoot()
	if err != nil {
		return nil, err
	}

	wd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("get working directory: %w", err)
	}

	if err := os.Chdir(root); err != nil {
		return nil, fmt.Errorf("change to module root: %w", err)
	}

	defer func() {
		_ = os.Chdir(wd)
	}()

	// Comments are read from this module, so the walk has to start at the module root
	// with a relative path. An absolute path is discarded by path.Join.
	reflector := new(jsonschema.Reflector)

	err = reflector.AddGoComments(
		"open-cluster-management.io/policy-generator-plugin",
		".",
		jsonschema.WithFullComment(),
	)
	if err != nil {
		return nil, fmt.Errorf("load Go field comments: %w", err)
	}

	return reflector.Reflect(new(internal.Plugin)), nil
}

func moduleRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("locate module root")
	}

	return filepath.Dir(filepath.Dir(file)), nil
}
