//go:build fingerprint_capture

// Command capture records the first flight of a fresh Chrome session and
// compares it with the committed desktop Chrome golden. It can also refresh
// the synthetic reference or capture a QUIC Initial.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/connect/fingerprint"
)

// errDrift gives callers a distinct status for a successful capture with drift.
var errDrift = errors.New("the capture drifted from the committed golden")

type toleratedExtensions map[uint16][]byte

func (self toleratedExtensions) String() string { return "" }

func (self toleratedExtensions) Set(value string) error {
	typeText, payloadText, ok := strings.Cut(value, "=")
	if !ok {
		return fmt.Errorf("want TYPE=HEXPAYLOAD, got %q", value)
	}
	extensionType, err := strconv.ParseUint(typeText, 16, 16)
	if err != nil {
		return err
	}
	payload, err := hex.DecodeString(payloadText)
	if err != nil {
		return err
	}
	self[uint16(extensionType)] = payload
	return nil
}

func main() {
	synthetic := flag.Bool("synthetic", false, "regenerate the synthetic golden from uTLS")
	localBrowser := flag.String("local-browser", "", "use a locally installed Chromium browser: auto or a binary path")
	chromeBinary := flag.String("chrome-binary", "", "use this local Chrome binary instead of Docker")
	chromeImage := flag.String("chrome-image", "chromedp/headless-shell:stable", "headless Chrome Docker image")
	chromeVersion := flag.String("chrome-version", "", "version to stamp on the golden (required for Docker)")
	goldenDir := flag.String("golden-dir", "fingerprint/testdata/fingerprints", "directory to write goldens into")
	captureQuic := flag.Bool("quic", false, "also capture the QUIC Initial (forces Chrome onto h3)")
	timeout := flag.Duration("timeout", 60*time.Second, "how long to wait for Chrome to connect")
	failOnDrift := flag.Bool("fail-on-drift", false, "exit with status 3 when the capture differs from the golden")
	tolerated := make(toleratedExtensions)
	flag.Var(tolerated, "tolerate-extension", "allow an additional extension with an exact payload, TYPE=HEXPAYLOAD in hex (repeatable)")
	flag.Parse()

	var err error
	if *synthetic {
		err = writeSyntheticGolden(*goldenDir)
	} else {
		var browser chromeBrowser
		browser, err = prepareBrowser(*localBrowser, *chromeBinary, *chromeImage, *chromeVersion, *timeout)
		if err == nil {
			err = captureTlsClientHello(browser, *goldenDir, *timeout, *failOnDrift, tolerated)
		}
		if err == nil && *captureQuic {
			err = captureQuicInitial(browser, *goldenDir, *timeout)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "capture: %s\n", err)
		if errors.Is(err, errDrift) {
			os.Exit(3)
		}
		os.Exit(1)
	}
}

// writeSyntheticGolden reproduces the committed synthetic golden from the
// impl-independent uTLS generator.
func writeSyntheticGolden(goldenDir string) error {
	raw, err := fingerprint.GenerateChromeHello(fingerprint.ServerName)
	if err != nil {
		return err
	}
	path := filepath.Join(goldenDir, filepath.Base(fingerprint.GoldenChrome133Synthetic.Path))
	if err := fingerprint.WriteGoldenFile(path, raw); err != nil {
		return err
	}
	fmt.Printf("wrote synthetic golden %s (%d bytes, uTLS HelloChrome_133)\n", path, len(raw))
	return nil
}

// captureTlsClientHello selects a hello for the endpoint's SNI, writes the
// fixture and provenance, and compares it with the committed desktop capture.
func captureTlsClientHello(browser chromeBrowser, goldenDir string, timeout time.Duration, failOnDrift bool, tolerated toleratedExtensions) error {
	endpoint, err := fingerprint.NewEndpoint(fingerprint.EndpointOptions{BindHost: browser.bindHost()})
	if err != nil {
		return err
	}
	defer endpoint.Close()
	url := fmt.Sprintf("https://%s:%d/", fingerprint.ServerName, endpoint.Port())
	fmt.Printf("capturing Chrome %s at %s\n", browser.version, url)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	runErr := browser.run(ctx, endpoint.Port(), url, false)

	for _, capture := range endpoint.CapturedClientHellos() {
		got, err := fingerprint.ParseClientHello(capture.Message)
		if err != nil || got.ServerName != fingerprint.ServerName {
			continue
		}
		if runErr != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "capture: browser failed after recording the hello: %s\n", runErr)
		}
		got.RecordCount = capture.RecordCount
		base := filepath.Join(goldenDir, fmt.Sprintf("chrome-%s-clienthello", browser.version))
		if err := fingerprint.WriteGoldenFile(base+".bin", capture.Message); err != nil {
			return err
		}
		if err := writeCaptureMeta(base+".meta.json", browser, capture); err != nil {
			return err
		}
		fmt.Printf("wrote %s.bin and its metadata (%d bytes, %d records)\n", base, len(capture.Message), capture.RecordCount)
		return compareCapture(got, failOnDrift, tolerated)
	}
	if runErr != nil {
		return fmt.Errorf("no hello for %s: %w", fingerprint.ServerName, runErr)
	}
	return fmt.Errorf("no hello for %s was captured", fingerprint.ServerName)
}

func compareCapture(got *fingerprint.ClientHelloFingerprint, failOnDrift bool, tolerated toleratedExtensions) error {
	golden, err := fingerprint.LoadGolden(fingerprint.GoldenChrome158)
	if err != nil {
		return err
	}
	opts := fingerprint.DiffOptions{
		ExpectedServerName:        fingerprint.ServerName,
		ExpectedAlpnProtocols:     golden.Fingerprint.AlpnProtocols,
		ExpectApplicationSettings: len(golden.Fingerprint.AlpsProtocols) != 0,
		ExpectRecordCount:         1,
		TolerateExtensions:        tolerated,
	}
	drifts := fingerprint.Diff(golden.Fingerprint, got, opts)
	fmt.Println(fingerprint.FormatDrift(golden.Ref, drifts))
	if failOnDrift && len(drifts) != 0 {
		return fmt.Errorf("%w: %d field(s)", errDrift, len(drifts))
	}
	return nil
}

func writeCaptureMeta(path string, browser chromeBrowser, capture fingerprint.CapturedClientHello) error {
	description := browser.image
	source := "Chromium headless shell in Docker"
	if browser.path != "" {
		description = browser.path
		source = "Chrome from a local binary"
	}
	meta := map[string]any{
		"chrome_version":  browser.version,
		"browser_version": browser.build,
		"capture_date":    time.Now().UTC().Format("2006-01-02"),
		"source":          source + ", captured at the local fingerprint endpoint",
		"browser":         description,
		"platform":        runtime.GOOS + "/" + runtime.GOARCH,
		"server_name":     fingerprint.ServerName,
		"record_count":    capture.RecordCount,
		"message_bytes":   len(capture.Message),
		"synthetic":       false,
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func captureQuicInitial(browser chromeBrowser, goldenDir string, timeout time.Duration) error {
	endpoint, err := fingerprint.NewQuicEndpoint(fingerprint.QuicEndpointOptions{BindHost: browser.bindHost()})
	if err != nil {
		return err
	}
	defer endpoint.Close()
	_, portText, err := net.SplitHostPort(endpoint.Addr().String())
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("https://%s:%d/", fingerprint.ServerName, port)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	runErr := browser.run(ctx, port, url, true)
	initials := endpoint.CapturedInitials()
	if len(initials) == 0 {
		if runErr != nil {
			return fmt.Errorf("no QUIC Initial: %w", runErr)
		}
		return fmt.Errorf("no QUIC Initial was captured")
	}
	got, err := fingerprint.ParseQuicInitial(initials[0])
	if err != nil {
		return err
	}
	path := filepath.Join(goldenDir, fmt.Sprintf("chrome-%s-quic-initial.bin", browser.version))
	if err := fingerprint.WriteGoldenFile(path, initials[0]); err != nil {
		return err
	}
	fmt.Printf("wrote QUIC golden %s (%d bytes); version %08x, type %s, padded to %d\n",
		path, len(initials[0]), got.Version, got.PacketType, got.DatagramLength)
	return nil
}

const dockerHeadlessShell = "/headless-shell/headless-shell"

type chromeBrowser struct {
	path    string
	image   string
	version string
	build   string
}

func (self chromeBrowser) bindHost() string {
	if self.path != "" {
		return "127.0.0.1"
	}
	return "0.0.0.0"
}

func (self chromeBrowser) run(ctx context.Context, port int, url string, forceQuic bool) error {
	flags := []string{
		"--headless=new", "--no-sandbox", "--disable-gpu", "--dump-dom",
		"--ignore-certificate-errors", "--no-proxy-server",
		fmt.Sprintf("--host-resolver-rules=MAP %s 127.0.0.1", fingerprint.ServerName),
	}
	if forceQuic {
		flags = append(flags, "--enable-quic", fmt.Sprintf("--origin-to-force-quic-on=%s:%d", fingerprint.ServerName, port))
	}
	flags = append(flags, url)
	if self.path != "" {
		return runLocalBrowser(ctx, self.path, flags)
	}

	args := []string{"run", "--rm", "--network", "host", "--entrypoint", dockerHeadlessShell, self.image}
	cmd := exec.CommandContext(ctx, "docker", append(args, flags...)...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
