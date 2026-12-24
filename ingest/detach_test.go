package ingest

import (
	"context"
	"errors"
	"testing"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-platform-kit/propagation"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/trace"

	"github.com/go-make-bytes/trust-anchor/trust"
)

// keepingRefresher keeps the context a cycle hands it, as an HTTP client's
// dialer or a database driver may.
type keepingRefresher struct {
	fakeRefresher
	kept context.Context
}

func (k *keepingRefresher) Refresh(ctx context.Context, prev *trust.Snapshot, boot *trust.Bootstrap) (*trust.Snapshot, error) {
	k.kept = ctx

	return k.fakeRefresher.Refresh(ctx, prev, boot)
}

// A cycle started by a request keeps its correlation id and trace after the
// request ends, and nothing it keeps answers with a later request's values.
func TestRefreshContextOutlivesRequest(t *testing.T) {
	r := &keepingRefresher{fakeRefresher: fakeRefresher{err: errors.New("network down")}}
	m, _ := managerForTest(t, r)
	span := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}})

	a := azugo.NewTestApp()
	a.Start(t)
	defer a.Stop()

	a.Get("/refresh", func(ctx *azugo.Context) {
		ctx.Context().SetUserValue("who", "first")
		ctx.Context().SetUserValue(propagation.RequestValueName(), "cid-first")
		ctx.SetContext(trace.ContextWithSpanContext(ctx.Context(), span))
		m.Refresh(ctx)
		if r.kept.Value("who") != "first" {
			t.Error("the request's values are not readable while it runs")
		}
		ctx.StatusCode(fasthttp.StatusNoContent)
	})
	seen, handled := 0, 0
	a.Get("/later", func(ctx *azugo.Context) {
		ctx.Context().SetUserValue("who", "later")
		ctx.Context().SetUserValue(propagation.RequestValueName(), "cid-later")
		handled++
		if r.kept.Value("who") == "later" {
			seen++
		}
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	get := func(path string) {
		resp, err := a.TestClient().Get(path)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusNoContent))
		fasthttp.ReleaseResponse(resp)
	}
	get("/refresh")
	for range 50 {
		get("/later")
	}

	qt.Assert(t, qt.Equals(handled, 50))
	qt.Check(t, qt.Equals(seen, 0))
	qt.Check(t, qt.IsNil(r.kept.Err()), qt.Commentf("the cycle must not be canceled with the request"))
	qt.Check(t, qt.Equals(propagation.CorrelationID(r.kept), "cid-first"))
	qt.Check(t, qt.IsTrue(trace.SpanContextFromContext(r.kept).Equal(span)))
}
