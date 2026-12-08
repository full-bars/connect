//go:build fingerprint_capture

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// The browsers to try when -local-browser is not an explicit path, by platform.
// Each is a real Chromium browser whose hello is Chrome-family.
func defaultLocalBrowserPaths() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		}
	case "linux":
		return []string{
			"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
			"/usr/bin/chromium", "/usr/bin/chromium-browser",
			"/usr/bin/brave-browser", "/usr/bin/microsoft-edge",
		}
	default:
		return nil
	}
}

// resolveLocalBrowser returns the explicit path when given, else the first
// default path that exists.
func resolveLocalBrowser(explicit string) (string, error) {
	if explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", fmt.Errorf("browser %q: %w", explicit, err)
		}
		return explicit, nil
	}
	for _, path := range defaultLocalBrowserPaths() {
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("no local Chromium browser found; pass -local-browser <path>")
}

var browserVersionPattern = regexp.MustCompile(`[0-9]+(?:\.[0-9]+){1,3}`)
var versionStampPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,3}$`)

func prepareBrowser(localBrowser, chromeBinary, image, version string, timeout time.Duration) (chromeBrowser, error) {
	if localBrowser != "" && chromeBinary != "" {
		return chromeBrowser{}, fmt.Errorf("pass only one of -local-browser and -chrome-binary")
	}
	browser := chromeBrowser{image: image, version: version}
	ctx, cancel := context.WithTimeout(context.Background(), min(timeout, 15*time.Second))
	defer cancel()
	var cmd *exec.Cmd
	if localBrowser == "" && chromeBinary == "" {
		if version == "" {
			return chromeBrowser{}, fmt.Errorf("-chrome-version is required with Docker")
		}
		cmd = exec.CommandContext(ctx, "docker", "run", "--rm", "--entrypoint", dockerHeadlessShell, image, "--version")
	} else {
		if localBrowser == "auto" {
			localBrowser = ""
		}
		if chromeBinary != "" {
			localBrowser = chromeBinary
		}
		path, err := resolveLocalBrowser(localBrowser)
		if err != nil {
			return chromeBrowser{}, err
		}
		browser.path = path
		cmd = exec.CommandContext(ctx, path, "--version")
	}
	output, err := cmd.Output()
	if err == nil {
		browser.build = strings.TrimSpace(string(output))
	} else {
		browser.build = "unknown"
		if version == "" {
			return chromeBrowser{}, fmt.Errorf("read browser version (pass -chrome-version to override): %w", err)
		}
	}
	if browser.version == "" {
		build := browserVersionPattern.FindString(browser.build)
		browser.version, _, _ = strings.Cut(build, ".")
	}
	if !versionStampPattern.MatchString(browser.version) {
		return chromeBrowser{}, fmt.Errorf("invalid Chrome version %q (pass -chrome-version)", browser.version)
	}
	return browser, nil
}

// A fresh profile keeps resumption tickets and local browser state out of
// the first flight. --dump-dom makes the browser exit after the navigation.
func runLocalBrowser(ctx context.Context, browserPath string, flags []string) error {
	profileDir, err := os.MkdirTemp("", "fingerprint-capture-profile-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(profileDir)
	profileArg := profileDir
	if runtime.GOOS == "linux" && strings.HasSuffix(strings.ToLower(browserPath), ".exe") {
		if output, err := exec.CommandContext(ctx, "wslpath", "-w", profileDir).Output(); err == nil {
			profileArg = strings.TrimSpace(string(output))
		}
	}
	args := []string{"--user-data-dir=" + profileArg, "--no-first-run", "--no-default-browser-check", "--disable-extensions"}
	cmd := exec.CommandContext(ctx, browserPath, append(args, flags...)...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
