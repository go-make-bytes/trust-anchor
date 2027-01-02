package routes

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	trustanchor "github.com/go-make-bytes/trust-anchor"
	"github.com/go-make-bytes/trust-anchor/routes/response"
	"github.com/go-make-bytes/trust-anchor/trust"
)

// qscdOnly narrows the bundle, so a value that is not a boolean is refused: read
// as false it would hand the caller the wider bundle without saying so.
func TestAnchorsQSCDOnlyTakesBooleansOnly(t *testing.T) {
	ta, _, _ := testApp(t)
	defer ta.Stop()
	tc := ta.TestClient()

	get := func(route, value string) (int, []byte) {
		t.Helper()
		resp, err := tc.Get(route,
			tc.WithHeader("X-Test-Scopes", "trust:read"),
			tc.WithQuery(map[string]any{"qscdOnly": value}))
		qt.Assert(t, qt.IsNil(err))
		status := resp.StatusCode()
		return status, read(t, resp)
	}
	count := func(value string) int {
		t.Helper()
		status, body := get("/v1/anchors.json", value)
		qt.Assert(t, qt.Equals(status, fasthttp.StatusOK), qt.Commentf("qscdOnly=%q", value))
		var out response.Anchors
		qt.Assert(t, qt.IsNil(json.Unmarshal(body, &out)))
		return len(out.Anchors)
	}

	for _, value := range []string{"true", "TRUE", "True", "on", "1"} {
		qt.Check(t, qt.Equals(count(value), 1), qt.Commentf("qscdOnly=%q", value))
	}
	// An empty value is an absent parameter, as for the other filters.
	for _, value := range []string{"false", "FALSE", "False", "off", "0", ""} {
		qt.Check(t, qt.Equals(count(value), 3), qt.Commentf("qscdOnly=%q", value))
	}
	for _, value := range []string{"ture", "treu", "yes", "t", "2", "true ", "true,false"} {
		for _, route := range []string{"/v1/anchors", "/v1/anchors.json"} {
			status, _ := get(route, value)
			qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity), qt.Commentf("%s qscdOnly=%q", route, value))
		}
	}
}

// An approval the store cannot save is the service's failure, not a missing
// anchor: 500, with the store's words in the log and not in the answer.
func TestApprovePendingFailedSave(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRUST_SNAPSHOT_DIR", dir)
	ta, app, snap := testApp(t)
	defer ta.Stop()
	tc := ta.TestClient()

	logs, observed := observer.New(zapcore.DebugLevel)
	qt.Assert(t, qt.IsNil(app.ReplaceLogger(zap.New(logs))))

	// A file where the versions' directory belongs: every save now fails.
	versions := filepath.Join(dir, "snapshots")
	qt.Assert(t, qt.IsNil(os.RemoveAll(versions)))
	qt.Assert(t, qt.IsNil(os.WriteFile(versions, nil, 0o600)))

	resp, err := tc.Post("/v1/pending/"+snap.Pending[0].Anchor.FingerprintSHA256+"/approve", nil,
		tc.WithHeader("X-Test-Scopes", "trust:admin"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusInternalServerError))
	body := string(read(t, resp))
	for _, leak := range []string{dir, "ingest:", "store:", "persist", "not a directory"} {
		qt.Check(t, qt.IsFalse(strings.Contains(body, leak)), qt.Commentf("%q in the answer: %s", leak, body))
	}

	logged := false
	for _, e := range observed.All() {
		if cause, ok := e.ContextMap()["error"].(string); ok && strings.Contains(cause, "persist approved snapshot") {
			logged = true
		}
	}
	qt.Check(t, qt.IsTrue(logged), qt.Commentf("the store's error is not in the log"))

	// Nothing was activated: the anchor still waits.
	qt.Check(t, qt.Equals(app.Manager().Active().ID, snap.ID))
	qt.Check(t, qt.Equals(len(app.Manager().Active().Pending), 1))
}

// With no snapshot there is nothing to look an anchor up in: the approval is
// answered like the reads, not as an unknown fingerprint.
func TestApprovePendingWithoutSnapshot(t *testing.T) {
	app := trustanchor.TestApp(t)
	qt.Assert(t, qt.IsNil(app.Store().SaveBootstrap(context.Background(), &trust.Bootstrap{
		Version: 1, OJReference: "C/2026/1944", ActivatedAt: time.Now().UTC(), Seeded: true,
	})))
	qt.Assert(t, qt.IsNil(app.Manager().Initialize(context.Background(), "")))
	app.Manager().SetRefresher(&fakeRefresher{err: context.Canceled})
	qt.Assert(t, qt.IsNil(Init(app)))
	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	defer ta.Stop()
	tc := ta.TestClient()

	resp, err := tc.Post("/v1/pending/deadbeef/approve", nil, tc.WithHeader("X-Test-Scopes", "trust:admin"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusServiceUnavailable))
	fasthttp.ReleaseResponse(resp)
}
