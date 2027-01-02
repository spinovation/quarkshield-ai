package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// isolateHome keeps scan records and license state out of the real home directory.
func isolateHome(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("LOCALAPPDATA", tmp)
	InitLicense()
	return tmp
}

func waitForScan(t *testing.T) {
	t.Helper()
	for i := 0; i < 500; i++ {
		currentScanState.Lock()
		running := currentScanState.Running
		currentScanState.Unlock()
		if !running {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("scan did not finish")
}

// A custom path that does not exist used to be skipped silently, and the page then
// reported a completed audit.
func TestScanRejectsNonexistentPath(t *testing.T) {
	home := isolateHome(t)
	missing := filepath.Join(home, "nonexistent-dir-xyz")
	body, _ := json.Marshal(ScanRequest{Path: missing, Mode: "custom"})

	for name, h := range map[string]http.HandlerFunc{"/api/scan/start": handleScanStart, "/api/scan": handleLegacyScan} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, name, strings.NewReader(string(body))))
		waitForScan(t)
		var out struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusBadRequest || !strings.Contains(out.Error, missing) {
			t.Errorf("%s: status %d body %q, want 400 with a JSON error naming the path", name, rec.Code, rec.Body.String())
		}
	}
	if list, err := ListScanHistory(); err != nil || len(list) != 0 {
		t.Errorf("rejected scan was archived: %d record(s), err %v", len(list), err)
	}
}

// The page offers "~/.ssh" style paths, which the scanner does not expand itself.
func TestResolveScanPathExpandsHome(t *testing.T) {
	home := isolateHome(t)
	if err := os.Mkdir(filepath.Join(home, "certs"), 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, "certs", "a.crt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"~": home, "~/certs": filepath.Join(home, "certs"), " " + file + " ": file} {
		got, err := resolveScanPath(in)
		if err != nil || got != want {
			t.Errorf("resolveScanPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestBrowseHandler(t *testing.T) {
	picked := 0
	pick := func() string { picked++; return "/tmp/chosen" }
	call := func(method string, available bool) (int, map[string]interface{}) {
		rec := httptest.NewRecorder()
		browseHandler(func() bool { return available }, pick)(rec, httptest.NewRequest(method, "/api/browse", nil))
		out := map[string]interface{}{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	if code, _ := call(http.MethodGet, true); code != http.StatusMethodNotAllowed || picked != 0 {
		t.Errorf("GET: status %d, picker calls %d; want 405 and no dialog", code, picked)
	}
	if code, out := call(http.MethodPost, true); code != http.StatusOK || out["path"] != "/tmp/chosen" || out["available"] != true {
		t.Errorf("POST: status %d body %v", code, out)
	}
	if code, out := call(http.MethodPost, false); code != http.StatusOK || out["path"] != "" || out["available"] != false || picked != 1 {
		t.Errorf("POST without a dialog: status %d body %v, picker calls %d", code, out, picked)
	}
}

// The page must use the method the handler accepts.
func TestPageBrowsesWithPost(t *testing.T) {
	html, err := embeddedWebFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`fetch\('/api/browse',\s*\{\s*method:\s*'POST'`).Match(html) {
		t.Error("page does not POST to /api/browse")
	}
}

// The terminal banner tells the user to click Exit, so the page must offer it.
func TestPageHasExitControl(t *testing.T) {
	html, err := embeddedWebFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`onclick="[^"]*exitApp\(\)`).Match(html) {
		t.Error("nothing in the page calls exitApp()")
	}
}

func TestExitHandler(t *testing.T) {
	stopped := make(chan struct{}, 1)
	h := exitHandler(func() { stopped <- struct{}{} })

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/exit", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: status %d, want 405", rec.Code)
	}
	select {
	case <-stopped:
		t.Fatal("GET shut the server down")
	case <-time.After(700 * time.Millisecond):
	}

	rec = httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/api/exit", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "shutting_down") {
		t.Errorf("POST: status %d body %s", rec.Code, rec.Body.String())
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("POST did not shut the server down")
	}
}

func TestUninstallHandler(t *testing.T) {
	root, home := installedTree(t)
	steps := make(chan string, 2)
	runs := 0
	h := uninstallHandler(func() uninstallResult {
		runs++
		u := &linuxUninstall{root: root, homes: []string{home}, command: func(string, ...string) error {
			t.Error("systemctl must not run without root")
			return nil
		}}
		u.run()
		return u.result()
	}, func() {
		time.Sleep(20 * time.Millisecond)
		steps <- "delete app"
	}, func() { steps <- "stop" })

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/uninstall", nil))
	if rec.Code != http.StatusMethodNotAllowed || runs != 0 {
		t.Errorf("GET: status %d, %d uninstalls", rec.Code, runs)
	}

	rec = httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/api/uninstall", nil))
	var got uninstallResult
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "incomplete" || len(got.Removed) != len(userItems) || len(got.Failed) != len(systemItems) || len(got.Kept) != 1 {
		t.Errorf("result %+v", got)
	}
	// Stopping first would end the process before the app is deleted.
	for _, want := range []string{"delete app", "stop"} {
		select {
		case step := <-steps:
			if step != want {
				t.Errorf("got %q, want %q", step, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%q did not happen", want)
		}
	}
}

func TestLinuxUninstallResultStatus(t *testing.T) {
	for want, u := range map[string]*linuxUninstall{
		"uninstalled":   {removed: []string{"a"}},
		"incomplete":    {removed: []string{"a"}, failed: []string{"b"}},
		"nothing_found": {kept: []string{"c"}},
	} {
		if got := u.result().Status; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
