package brand_test

import (
	"path/filepath"
	"testing"

	"github.com/galtops/galt/internal/brand"
)

func TestDefaultConfigDirPrecedence(t *testing.T) {
	t.Run("env override wins", func(t *testing.T) {
		want := filepath.Join(t.TempDir(), "custom-home")
		t.Setenv(brand.HomeEnvVar, want)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "xdg"))

		got, err := brand.DefaultConfigDir()
		if err != nil {
			t.Fatalf("DefaultConfigDir: %v", err)
		}
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("xdg fallback", func(t *testing.T) {
		xdg := filepath.Join(t.TempDir(), "xdg")
		t.Setenv(brand.HomeEnvVar, "")
		t.Setenv("XDG_CONFIG_HOME", xdg)

		got, err := brand.DefaultConfigDir()
		if err != nil {
			t.Fatalf("DefaultConfigDir: %v", err)
		}
		want := filepath.Join(xdg, brand.AppName)
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}

func TestKubernetesStyleCartridgeAPIVersion(t *testing.T) {
	if brand.CartridgeAPIGroup != "galtops.com" {
		t.Fatalf("CartridgeAPIGroup = %q, want %q", brand.CartridgeAPIGroup, "galtops.com")
	}
	if brand.CartridgeAPIVersion != "galtops.com/v1alpha1" {
		t.Fatalf("CartridgeAPIVersion = %q, want %q", brand.CartridgeAPIVersion, "galtops.com/v1alpha1")
	}
}
